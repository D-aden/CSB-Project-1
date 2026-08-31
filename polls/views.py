import base64
import pickle
import urllib.request
from urllib.parse import urlparse

from django.db import connection
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.csrf import csrf_exempt

from django.contrib.auth.hashers import make_password, check_password

from .models import Question, Account, Note


def index(request):
    questions = Question.objects.order_by("-pub_date")[:10]
    logged_in = request.session.get("account_id")
    return render(request, "polls/index.html", {
        "questions": questions,
        "account_id": logged_in,
    })


# FLAW 1 - A03:2021 Injection (SQL injection)
# Endpoint: GET /polls/search/?q=<term>

def search(request):
    term = request.GET.get("q", "")

#     # -- VULNERABLE ----------------------------------------------------------
    sql = (
        "SELECT id, question_text FROM polls_question "
        "WHERE question_text LIKE '%" + term + "%'"
    )
    with connection.cursor() as cursor:
        cursor.execute(sql)
        rows = cursor.fetchall()
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    # Use a parameterized query. Send the value separately from the
    # SQL text, so it can never change the query structure.
    #
    # sql = ("SELECT id, question_text FROM polls_question "
    #        "WHERE question_text LIKE %s")
    # with connection.cursor() as cursor:
    #     cursor.execute(sql, ["%" + term + "%"])
    #     rows = cursor.fetchall()
    # ------------------------------------------------------------------------

    lines = ["{}: {}".format(r[0], r[1]) for r in rows]
    body = "Results for {!r}:\n".format(term) + "\n".join(lines)
    return HttpResponse(body, content_type="text/plain")


# FLAW 2 - A02:2021 Cryptographic Failures (plain-text password storage)
# Endpoints: POST /polls/register/ , POST /polls/login/
@csrf_exempt  # relaxed only so the demo can be driven with curl; not the flaw.
def register(request):
    if request.method != "POST":
        return HttpResponse("POST username & password to register.", status=405)
    username = request.POST.get("username", "")
    password = request.POST.get("password", "")
    if not username or not password:
        return HttpResponse("username and password required", status=400)

    # -- VULNERABLE ----------------------------------------------------------
    acct = Account.objects.create(
        username=username,
        password=password,         # plaintext
        api_key="key-" + username,
    )
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    # No text password persisited but stored a salted hash produced by Django's   
    # password hashers (PBKDF2 by default)
    #
    # acct = Account.objects.create(
    #     username=username,
    #     password=make_password(password),     # salted PBKDF2 hash
    #     api_key="key-" + username,
    # )
    # ------------------------------------------------------------------------

    return JsonResponse({"created": acct.username, "id": acct.id})


@csrf_exempt
def login(request):
    if request.method != "POST":
        return HttpResponse("POST username & password to log in.", status=405)
    username = request.POST.get("username", "")
    password = request.POST.get("password", "")
    try:
        acct = Account.objects.get(username=username)
    except Account.DoesNotExist:
        return HttpResponse("invalid credentials", status=401)

    # -- VULNERABLE ----------------------------------------------------------
    ok = (acct.password == password)
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    # Compare against the stored hash with a constant-time verifier.
    # ok = check_password(password, acct.password)
    # ------------------------------------------------------------------------

    if not ok:
        return HttpResponse("invalid credentials", status=401)
    request.session["account_id"] = acct.id
    return JsonResponse({"logged_in_as": acct.username})


def profile(request):
    """Shows the logged-in account's own secret api_key."""
    account_id = request.session.get("account_id")
    if not account_id:
        return HttpResponse("not logged in", status=401)
    acct = get_object_or_404(Account, id=account_id)
    return JsonResponse({"username": acct.username, "api_key": acct.api_key})


# FLAW 3 - A01:2021 Broken Access Control (IDOR)
# Endpoint: GET /polls/notes/<note_id>/
def note_detail(request, note_id):
    account_id = request.session.get("account_id")
    if not account_id:
        return HttpResponse("not logged in", status=401)

    # -- VULNERABLE ----------------------------------------------------------
    note = get_object_or_404(Note, id=note_id)
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    # The server enforces ownership; the object id from the
    # URL can no longer be used to reach another user's data.
    #
    # note = get_object_or_404(Note, id=note_id, owner_id=account_id)
    # ------------------------------------------------------------------------

    return JsonResponse({
        "id": note.id,
        "owner": note.owner.username,
        "title": note.title,
        "body": note.body,
    })


# FLAW 4 - A08:2021 Software and Data Integrity Failures
#          (insecure deserialization of untrusted data -> RCE)
# Endpoint: POST /polls/prefs/load/   body field: data=<base64 pickle>
@csrf_exempt
def load_prefs(request):
    if request.method != "POST":
        return HttpResponse("POST data=<base64 pickle> to load prefs.", status=405)
    blob = request.POST.get("data", "")
    try:
        raw = base64.b64decode(blob)
    except Exception:
        return HttpResponse("bad base64", status=400)

    # -- VULNERABLE ----------------------------------------------------------
    prefs = pickle.loads(raw)
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    # Use a safe, data-only format such as JSON, which cannot 
    # instantiate arbitrary objects or run code.
    
    # import json
    # try:
    #     prefs = json.loads(raw.decode("utf-8"))
    # except Exception:
    #     return HttpResponse("bad json", status=400)
    # if not isinstance(prefs, dict):
    #     return HttpResponse("prefs must be an object", status=400)
    # ------------------------------------------------------------------------

    return JsonResponse({"loaded_prefs": str(prefs)})


# FLAW 5 - A10:2021 Server-Side Request Forgery (SSRF)
# Endpoint: GET /polls/fetch/?url=<url>
def fetch_url(request):
    url = request.GET.get("url", "")
    if not url:
        return HttpResponse("pass ?url=", status=400)

    # -- VULNERABLE ----------------------------------------------------------
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            content = resp.read(2000)
    except Exception as exc:
        return HttpResponse("fetch error: {}".format(exc), status=502)
    # ------------------------------------------------------------------------

    # -- FIX -----------------------------------------------------------------
    #
    # import ipaddress, socket
    # parsed = urlparse(url)
    # if parsed.scheme not in ("http", "https"):
    #     return HttpResponse("scheme not allowed", status=400)
    # host = parsed.hostname or ""
    # try:
    #     infos = socket.getaddrinfo(host, None)
    # except Exception:
    #     return HttpResponse("cannot resolve host", status=400)
    # for info in infos:
    #     ip = ipaddress.ip_address(info[4][0])
    #     if (ip.is_private or ip.is_loopback or ip.is_link_local
    #             or ip.is_reserved or ip.is_multicast):
    #         return HttpResponse("destination not allowed", status=400)
    # with urllib.request.urlopen(url, timeout=5) as resp:
    #     content = resp.read(2000)
    # ------------------------------------------------------------------------

    return HttpResponse(content, content_type="text/plain")



def detail(request, question_id):
    question = get_object_or_404(Question, id=question_id)
    return render(request, "polls/detail.html", {"question": question})


def vote(request, question_id):
    from django.db.models import F
    from django.shortcuts import redirect
    from .models import Choice
    question = get_object_or_404(Question, id=question_id)
    try:
        choice = question.choice_set.get(id=request.POST.get("choice"))
    except (Choice.DoesNotExist, ValueError, TypeError):
        return render(request, "polls/detail.html",
                      {"question": question, "error": "Please select a choice."})
    choice.votes = F("votes") + 1
    choice.save()
    return redirect("polls:results", question_id=question.id)


def results(request, question_id):
    question = get_object_or_404(Question, id=question_id)
    return render(request, "polls/results.html", {"question": question})


def login_page(request):
    return render(request, "polls/login.html")


def notes_index(request):
    account_id = request.session.get("account_id")
    notes = Note.objects.filter(owner_id=account_id) if account_id else []
    return render(request, "polls/notes_list.html",
                  {"notes": notes, "account_id": account_id})


def settings_page(request):
    return render(request, "polls/settings.html")