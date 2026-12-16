from django import template

from panel.wg_health import status_data
from panel.wg_views import entry_problem

register = template.Library()
register.simple_tag(entry_problem)
register.simple_tag(status_data)
