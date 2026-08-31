from django.db import models

class Question(models.Model):
    question_text = models.CharField(max_length=200)
    pub_date = models.DateTimeField("date published")

    def __str__(self):
        return self.question_text


class Choice(models.Model):
    question = models.ForeignKey(Question, on_delete=models.CASCADE)
    choice_text = models.CharField(max_length=200)
    votes = models.IntegerField(default=0)

    def __str__(self):
        return self.choice_text

# VULNERABLE (Flaw 2, A02:2021 Cryptographic Failures):
#       The password is stored in a plaintext with no hashing. 
#       All who can read the database can read every password. 

# FIX: Store only a salted hash not plaintext password.

class Account(models.Model):
    username = models.CharField(max_length=150, unique=True)
    password = models.CharField(max_length=256)
    api_key = models.CharField(max_length=64, default="key-unset")
    is_admin = models.BooleanField(default=False)

    def __str__(self):
        return self.username



# Notes are private and to only one Account. Demonstrates broken access control (IDOR)

class Note(models.Model):
    owner = models.ForeignKey(Account, on_delete=models.CASCADE)
    title = models.CharField(max_length=200)
    body = models.TextField()

    def __str__(self):
        return f"{self.title} (owner={self.owner.username})"
