"""Freigaben-Seite: Dienstgruppen (Buendel von Diensten, z.B. FreeIPA) und
Freigaben (Quellgruppe darf Zielgruppe auf einer Dienstgruppe erreichen).
Logik in policies.py; hier nur Formular-Verarbeitung und das sofortige
Anwenden der betroffenen Clients."""

from flask import flash, redirect, render_template, request, url_for

from .. import acl, app, policies as policies_module, tags as tags_module
from ..db import get_db


def _int_or_none(raw):
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _flash_apply_result(prefix, count, errors):
    if errors:
        flash(f"{prefix}, aber Anwenden fehlgeschlagen bei: " + "; ".join(errors), "error")
    elif count:
        flash(f"{prefix} und fuer {count} Client(s) angewendet.", "success")
    else:
        flash(f"{prefix} (keine Clients betroffen).", "success")


@app.route("/policies")
def policies():
    db = get_db()
    service_groups = policies_module.list_service_groups(db)
    return render_template(
        "policies.html",
        policies=policies_module.list_policies(db),
        service_groups=service_groups,
        services_by_group={g["id"]: policies_module.service_group_services(db, g["id"]) for g in service_groups},
        member_ids_by_group={g["id"]: policies_module.get_service_group_member_ids(db, g["id"]) for g in service_groups},
        all_services=db.execute("SELECT * FROM services ORDER BY is_builtin DESC, name").fetchall(),
        all_tags=tags_module.tags_with_member_counts(db),
    )


@app.route("/policies/add", methods=["POST"])
def add_policy():
    db = get_db()
    name = request.form.get("name", "")
    src_tag_id = _int_or_none(request.form.get("src_tag_id"))
    dest_tag_id = _int_or_none(request.form.get("dest_tag_id"))
    service_group_id = _int_or_none(request.form.get("service_group_id"))
    if None in (src_tag_id, dest_tag_id, service_group_id):
        flash("Bitte Quellgruppe, Zielgruppe und Dienstgruppe waehlen.", "error")
        return redirect(url_for("policies"))
    ok, error = policies_module.create_policy(db, name, src_tag_id, dest_tag_id, service_group_id)
    if not ok:
        flash(error, "error")
        return redirect(url_for("policies"))
    policy_id = db.execute("SELECT id FROM policies WHERE name = ?", (name.strip(),)).fetchone()["id"]
    count, errors = acl.apply_clients(db, policies_module.affected_client_ids_for_policy(db, policy_id))
    _flash_apply_result(f"Freigabe {name.strip()!r} angelegt", count, errors)
    return redirect(url_for("policies"))


@app.route("/policies/<int:policy_id>/delete", methods=["POST"])
def delete_policy(policy_id):
    db = get_db()
    policy = db.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
    if not policy:
        return redirect(url_for("policies"))
    # Betroffene VOR dem Loeschen ermitteln - danach fehlt die Verknuepfung.
    affected = policies_module.affected_client_ids_for_policy(db, policy_id)
    policies_module.delete_policy(db, policy_id)
    count, errors = acl.apply_clients(db, affected)
    _flash_apply_result(f"Freigabe {policy['name']!r} geloescht", count, errors)
    return redirect(url_for("policies"))


@app.route("/service-groups/add", methods=["POST"])
def add_service_group():
    db = get_db()
    name = request.form.get("name", "")
    ok, error = policies_module.create_service_group(db, name)
    if ok:
        flash(f"Dienstgruppe {name.strip()!r} angelegt - jetzt Dienste anhaken.", "success")
    else:
        flash(error, "error")
    return redirect(url_for("policies"))


@app.route("/service-groups/<int:group_id>/delete", methods=["POST"])
def delete_service_group(group_id):
    db = get_db()
    ok, error = policies_module.delete_service_group(db, group_id)
    flash("Dienstgruppe geloescht." if ok else error, "success" if ok else "error")
    return redirect(url_for("policies"))


@app.route("/service-groups/<int:group_id>/members/set", methods=["POST"])
def set_service_group_members(group_id):
    db = get_db()
    group = db.execute("SELECT * FROM service_groups WHERE id = ?", (group_id,)).fetchone()
    if not group:
        flash("Dienstgruppe nicht gefunden.", "error")
        return redirect(url_for("policies"))
    service_ids = {i for i in (_int_or_none(raw) for raw in request.form.getlist("service_ids")) if i is not None}
    policies_module.set_service_group_members(db, group_id, service_ids)
    count, errors = acl.apply_clients(db, policies_module.affected_client_ids_for_service_group(db, group_id))
    _flash_apply_result(f"Dienste von {group['name']!r} aktualisiert", count, errors)
    return redirect(url_for("policies"))
