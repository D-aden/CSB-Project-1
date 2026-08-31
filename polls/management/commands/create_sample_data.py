"""Create sample data: two users, their private notes, and poll questions.

Usage: python manage.py create_sample_data
"""
from django.core.management.base import BaseCommand
from django.db import connection
from django.utils import timezone
 
from polls.models import Question, Choice, Account, Note
 
 
class Command(BaseCommand):
    help = "Create harmless demo accounts, notes and questions."
 
    def handle(self, *args, **options):
        # Remove existing rows.
        Note.objects.all().delete()
        Choice.objects.all().delete()
        Question.objects.all().delete()
        Account.objects.all().delete()
 
        # Reset the auto-increment counters so ids start again at 1.
        # SQLite tracks them in sqlite_sequence; other backends use sequences.
        with connection.cursor() as cursor:
            if connection.vendor == "sqlite":
                cursor.execute(
                    "DELETE FROM sqlite_sequence "
                    "WHERE name IN ('polls_note','polls_choice',"
                    "'polls_question','polls_account')"
                )
            elif connection.vendor == "postgresql":
                for table in ("polls_note", "polls_choice",
                              "polls_question", "polls_account"):
                    cursor.execute(
                        "ALTER SEQUENCE {}_id_seq RESTART WITH 1".format(table)
                    )
 
        # Questions and their choices.
        q1 = Question.objects.create(
            question_text="What is your favorite color?",
            pub_date=timezone.now(),
        )
        for c in ("Blue", "Green", "Red"):
            Choice.objects.create(question=q1, choice_text=c)
        q2 = Question.objects.create(
            question_text="Cats or dogs?",
            pub_date=timezone.now(),
        )
        for c in ("Cats", "Dogs"):
            Choice.objects.create(question=q2, choice_text=c)
 
        # NOTE: passwords stored in clear text on purpose (Flaw 2 demo).
        brigitte = Account.objects.create(
            username="brigitte", password="brigitte-pass-123",
            api_key="key-brigitte-SECRET", is_admin=False,
        brigitte = Account.objects.create(
            username="brigitte", password="brigitte-pass-123",
            api_key="key-brigitte-SECRET", is_admin=False,
        )
        emannuel = Account.objects.create(
            username="emannuel", password="emannuel-pass-456",
            api_key="key-emannuel-SECRET", is_admin=False,
        )
 
        n1 = Note.objects.create(owner=brigitte, title="Brigitte private",
                                 body="Brigitte's confidential note.")
        n2 = Note.objects.create(owner=emannuel, title="Emannuel private",
                                 body="Emannuel's confidential note. emannuel_secret_flag=42")
 
        self.stdout.write(self.style.SUCCESS(
            "Created accounts: brigitte(id={}), emannuel(id={}). "
            "Notes: id={} owner=brigitte, id={} owner=emannuel.".format(
                brigitte.id, emannuel.id, n1.id, n2.id)
        ))
