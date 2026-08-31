from django.urls import path

from . import views

app_name = "polls"
urlpatterns = [
    path("", views.index, name="index"),

    path("account/login/", views.login_page, name="login_page"),
    path("notes/", views.notes_index, name="notes_index"),
    path("settings/", views.settings_page, name="settings_page"),
    path("<int:question_id>/", views.detail, name="detail"),
    path("<int:question_id>/results/", views.results, name="results"),
    path("<int:question_id>/vote/", views.vote, name="vote"),

    # Flaw 1 - A03 Injection
    path("search/", views.search, name="search"),
    # Flaw 2 - A02 Cryptographic Failures
    path("register/", views.register, name="register"),
    path("login/", views.login, name="login"),
    path("profile/", views.profile, name="profile"),
    # Flaw 3 - A01 Broken Access Control
    path("notes/<int:note_id>/", views.note_detail, name="note_detail"),
    # Flaw 4 - A08 Software and Data Integrity Failures
    path("prefs/load/", views.load_prefs, name="load_prefs"),
    # Flaw 5 - A10 SSRF
    path("fetch/", views.fetch_url, name="fetch_url"),
]