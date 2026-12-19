from urllib.parse import urlsplit

from django import forms
from django.contrib.auth.forms import PasswordChangeForm

from .models import DOMAIN_RE, ROUTER_DOMAIN_PATTERN, ROUTER_DOMAIN_RE, Connection, PanelLink, Router, User


class RouterForm(forms.ModelForm):
    craze_domain = forms.CharField(
        label="CrazeDNS-домен роутера",
        required=False,
        max_length=253,
        widget=forms.TextInput(attrs={
            "pattern": ROUTER_DOMAIN_PATTERN,
            "maxlength": 253,
            "placeholder": "router.example.com",
        }),
        help_text="Домен без протокола, пути и порта; максимум третий уровень, например router.example.com.",
    )

    class Meta:
        model = Router
        fields = ["name"]

    def clean_craze_domain(self):
        value = self.cleaned_data["craze_domain"].strip().lower()
        if value and not ROUTER_DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Укажите корректный домен не глубже третьего уровня (не более трёх частей), например router.example.com.")
        return value


class RouterNameForm(forms.ModelForm):
    class Meta:
        model = Router
        fields = ["name"]
        labels = {"name": "Название клиента"}
        widgets = {"name": forms.TextInput(attrs={"maxlength": 100, "autocomplete": "off"})}

    def clean_name(self):
        value = self.cleaned_data["name"].strip()
        if not value:
            raise forms.ValidationError("Укажите название клиента.")
        return value


class RouterDomainForm(forms.Form):
    domain = forms.CharField(
        label="CrazeDNS-домен роутера",
        required=False,
        max_length=253,
        widget=forms.TextInput(attrs={
            "pattern": ROUTER_DOMAIN_PATTERN,
            "maxlength": 253,
            "placeholder": "router.example.com",
        }),
        help_text="Домен без протокола, пути и порта; максимум третий уровень, например router.example.com.",
    )

    def clean_domain(self):
        value = self.cleaned_data["domain"].strip().lower()
        if value and not ROUTER_DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Укажите корректный домен не глубже третьего уровня (не более трёх частей), например router.example.com.")
        return value


class PanelAccessForm(forms.ModelForm):
    name = forms.CharField(label="Название панели", max_length=100)

    class Meta:
        model = PanelLink
        fields = ["name", "kind", "domain"]
        labels = {"kind": "Тип панели", "domain": "Домен панели"}
        help_texts = {"domain": "Без https://, пути и порта. Например, awg.example.com."}
        widgets = {
            "kind": forms.Select(),
            "domain": forms.TextInput(attrs={
                "pattern": DOMAIN_RE.pattern[:-2],
                "placeholder": "router.example.com",
                "maxlength": 253,
                "autocomplete": "url",
            }),
        }

    def clean_domain(self):
        value = self.cleaned_data["domain"].strip().lower()
        if not DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Введите домен без протокола, пути и порта.")
        if self.cleaned_data.get("kind") == PanelLink.Kind.ROUTER and not ROUTER_DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Домен роутера может быть не глубже третьего уровня, например router.example.com.")
        return value

    def clean_name(self):
        value = self.cleaned_data["name"].strip()
        if not value:
            raise forms.ValidationError("Укажите название панели.")
        return value


class ConnectionForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._existing_secret = self.instance.password if self.instance.pk else ""
        self.fields["password"].label = "Пароль или токен доступа"
        if "auth_method" in self.fields:
            self.fields["auth_method"].choices = [
                (Connection.AuthMethod.DIGEST, "Пароль Keenetic (автоматически)"),
                (Connection.AuthMethod.TOKEN, "Токен доступа"),
            ]
            self.fields["password"].help_text = (
                "У каждого подключения свой адрес и способ авторизации. Парольный режим проверяет RCI "
                "и для совместимых старых прошивок автоматически пробует Digest. Если конкретный роутер "
                "требует токен, выберите «Токен доступа». Версия ОС считывается с каждого устройства. "
                "После сохранения подключение проверяется сразу. Секрет шифруется; при редактировании "
                "оставьте поле пустым, чтобы сохранить текущий."
            )

    class Meta:
        model = Connection
        fields = ["name", "method", "endpoint", "auth_method", "username", "password"]
        labels = {
            "endpoint": "HTTPS-адрес роутера",
            "auth_method": "Авторизация RCI",
            "username": "Логин Keenetic",
            "password": "Пароль или токен доступа",
        }
        help_texts = {
            "endpoint": "HTTPS-адрес именно веб-интерфейса роутера, через который с сервера доступны RCI-команды /rci/show/version и /rci/show/interface. Адрес дополнительной панели AWG сюда не подходит.",
            "username": "Для токена поле не используется.",
        }
        widgets = {"password": forms.PasswordInput(render_value=False)}

    def clean_endpoint(self):
        endpoint = self.cleaned_data["endpoint"].rstrip("/")
        try:
            url = urlsplit(endpoint)
            if url.username is not None or url.port == 0:
                raise ValueError
        except ValueError:
            raise forms.ValidationError("Проверьте адрес и порт. Логин и пароль вводятся отдельно.") from None
        if not endpoint.startswith("https://"):
            raise forms.ValidationError("Для CrazeDNS используйте HTTPS.")
        return endpoint

    def save(self, commit=True):
        instance = super().save(commit=False)
        if self._existing_secret and not self.cleaned_data.get("password"):
            instance.password = self._existing_secret
        if commit:
            instance.save()
            self.save_m2m()
        return instance


class ClientCreateForm(ConnectionForm):
    class Meta(ConnectionForm.Meta):
        fields = ["name", "method", "endpoint", "auth_method", "username", "password"]
        help_texts = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.is_bound and "auth_method" not in self.data:
            self.data = self.data.copy()
            self.data["auth_method"] = Connection.AuthMethod.DIGEST
        self.fields["method"].widget = forms.HiddenInput()
        self.fields["name"].label = "Имя клиента"
        self.fields["endpoint"].label = "Адрес роутера"
        self.fields["endpoint"].widget.attrs["placeholder"] = "https://router.keenetic.pro"
        self.fields["auth_method"].label = "Способ входа"
        self.fields["auth_method"].choices = [("digest", "Пароль Keenetic"), ("token", "Токен доступа")]
        for field in ("endpoint", "username", "password"):
            self.fields[field].help_text = ""

    def clean(self):
        data = super().clean()
        if data.get("auth_method") == "token":
            if not data.get("password"):
                self.add_error("password", "Введите токен доступа.")
            data["username"] = ""
        elif not data.get("username") and "username" not in self.errors:
            self.add_error("username", "Введите логин Keenetic.")
        return data


class PanelForm(forms.Form):
    router = forms.CharField(label="Панель роутера", required=False)
    extra = forms.CharField(label="Дополнительная панель (например, AWG Manager)", required=False)
    router_link = forms.ModelChoiceField(label="Привязать к роутеру", required=False, queryset=Router.objects.none())
    extra_link = forms.ModelChoiceField(label="Привязать к роутеру", required=False, queryset=Router.objects.none())

    def __init__(self, *args, **kwargs):
        self.user = kwargs.pop("user")
        super().__init__(*args, **kwargs)
        routers = Router.objects.filter(owner=self.user).order_by("name")
        self.fields["router_link"].queryset = routers
        self.fields["extra_link"].queryset = routers
        self.fields["router"].widget.attrs.update(
            pattern=ROUTER_DOMAIN_PATTERN, maxlength=253, placeholder="router.example.com",
        )
        self.fields["extra"].widget.attrs.update(
            pattern=DOMAIN_RE.pattern[:-2], maxlength=253, placeholder="awg.example.com",
        )

    def clean_router(self):
        value = self._validate("router")
        if value and not ROUTER_DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Домен роутера может быть не глубже третьего уровня, например router.example.com.")
        return value

    def clean_extra(self):
        return self._validate("extra")

    def _validate(self, key):
        value = self.cleaned_data[key].strip().lower()
        if value and not DOMAIN_RE.fullmatch(value):
            raise forms.ValidationError("Введите домен без протокола, пути и порта.")
        return value


class AccountPasswordForm(PasswordChangeForm):
    pass


class UserCreateForm(forms.ModelForm):
    password = forms.CharField(label="Пароль", widget=forms.PasswordInput)

    class Meta:
        model = User
        fields = ["username", "password"]

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data["password"])
        if commit:
            user.save()
        return user
