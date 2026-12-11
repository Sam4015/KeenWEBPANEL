from django import forms

from .forms import ConnectionForm
from .models import Connection


def client_create_modal(request):
    if not getattr(request.user, "is_authenticated", False):
        return {}
    form = ConnectionForm(initial={"method": Connection.Method.DIRECT})
    form.fields["method"].widget = forms.HiddenInput()
    return {"client_create_form": form}
