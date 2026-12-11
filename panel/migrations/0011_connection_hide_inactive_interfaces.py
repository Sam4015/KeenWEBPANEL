from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("panel", "0010_connection_hidden_interface_groups"),
    ]

    operations = [
        migrations.AddField(
            model_name="connection",
            name="hide_inactive_interfaces",
            field=models.BooleanField(default=False),
        ),
    ]
