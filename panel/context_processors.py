from django.conf import settings

from .forms import ClientCreateForm
from .models import Connection
from .wg_setup import RouterLogin


def client_create_modal(request):
    if not getattr(request.user, "is_authenticated", False):
        return {}
    form = ClientCreateForm(initial={"method": Connection.Method.DIRECT}, auto_id="new_%s")
    return {"client_create_form": form, "wg_available": bool(settings.WG_ENDPOINT),
            "wg_login_form": RouterLogin(auto_id="new_%s", use_required_attribute=False)}
