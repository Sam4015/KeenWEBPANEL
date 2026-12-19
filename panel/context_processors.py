from django.conf import settings

from .forms import ClientCreateForm
from .models import Connection


def client_create_modal(request):
    if not getattr(request.user, "is_authenticated", False):
        return {}
    form = ClientCreateForm(initial={"method": Connection.Method.DIRECT}, auto_id="new_%s")
    return {"client_create_form": form, "wg_available": bool(settings.WG_ENDPOINT)}
