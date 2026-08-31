from django.contrib import admin

from .models import Question, Choice, Account, Note

admin.site.register(Question)
admin.site.register(Choice)
admin.site.register(Account)
admin.site.register(Note)
