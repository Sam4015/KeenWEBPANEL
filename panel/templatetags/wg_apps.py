from django import template

from panel.wg_views import entry_problem

register = template.Library()
register.simple_tag(entry_problem)
