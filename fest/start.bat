@echo off
REM ---- EDIT THESE, then double-click start.bat ----
set FEST_PIN=4821
set FEST_ADMIN_PIN=9137
REM Gmail example: turn on 2-step verification, then create an "App password" (16 letters)
set SMTP_HOST=smtp.gmail.com
set SMTP_PORT=587
set SMTP_USER=thiyaneshwar200206@gmail.com
set SMTP_PASS=ngak dlkt chwa cbjn
REM Optional: only allow college emails, e.g. set ALLOWED_EMAIL_DOMAINS=mycollege.edu
set ALLOWED_EMAIL_DOMAINS=
python run.py
pause
