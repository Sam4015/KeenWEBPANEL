from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("panel", "0006_connection_auth_method"),
    ]

    operations = [
        migrations.AddField(
            model_name="connection",
            name="interfaces_data",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="connection",
            name="interfaces_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
