"""Make the audit table refuse changes in PostgreSQL itself.

A trigger refuses any UPDATE, DELETE or TRUNCATE on audit_auditentry, even for
direct SQL. Inserts are still allowed. The statements are passed as a list so
that Django does not try to split the function body.

This stops mistakes and ordinary misuse. The database owner could still drop
the trigger, which is why off-server copies of the trail are also planned.
"""
from django.db import migrations

FORWARD = [
    """
    CREATE FUNCTION audit_entry_refuse_change() RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'Audit records can never be changed or deleted.'
            USING ERRCODE = 'restrict_violation';
    END;
    $$ LANGUAGE plpgsql
    """,
    """
    CREATE TRIGGER audit_entry_no_update_delete
        BEFORE UPDATE OR DELETE ON audit_auditentry
        FOR EACH ROW EXECUTE FUNCTION audit_entry_refuse_change()
    """,
    """
    CREATE TRIGGER audit_entry_no_truncate
        BEFORE TRUNCATE ON audit_auditentry
        FOR EACH STATEMENT EXECUTE FUNCTION audit_entry_refuse_change()
    """,
]

REVERSE = [
    "DROP TRIGGER audit_entry_no_truncate ON audit_auditentry",
    "DROP TRIGGER audit_entry_no_update_delete ON audit_auditentry",
    "DROP FUNCTION audit_entry_refuse_change()",
]


class Migration(migrations.Migration):

    dependencies = [
        ("audit", "0001_initial"),
    ]

    operations = [
        migrations.RunSQL(sql=FORWARD, reverse_sql=REVERSE),
    ]