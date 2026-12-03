# OABMS prototype (Online Address Book Management System)

Python 3 + Flask + SQLite. Covers SRS sections 3.2.1 to 3.2.4 (18 of 23 functional requirements, about 78%).

## Run
    pip install -r requirements.txt
    python app.py          # open http://127.0.0.1:5000
    python test_app.py     # smoke tests

Set OABMS_SECRET (session key) and OABMS_DB (database path) for anything beyond local demo.

## SRS traceability
| SRS | Requirement | Status |
|---|---|---|
| 3.2.1.1 / 3.2.1.1.1 | Registration, email + password-confirm validation | Done |
| 3.2.1.2 / 3.2.1.2.1 | Login, salted password hashes, deactivated accounts blocked | Done |
| 3.2.1.3 | Access control (login required) | Done |
| 3.2.2.1 - 3.2.2.1.3 | Add contact, required fields, phone/email format, duplicate check | Done |
| 3.2.2.2 - 3.2.2.5 | Update, delete with confirmation, view, owner-only access (403/404) | Done |
| 3.2.3.1 - 3.2.3.2.1 | Create/rename/delete groups, assign contact, delete keeps contacts | Done |
| 3.2.4.1 / 3.2.4.2 | Partial-match search, group filter, A-Z / Z-A sort | Done |
| 3.2.5.x | Import / export (CSV, vCard) | Not yet |
| 3.2.6.x | Admin: view/manage users, usage report | Not yet |

Notes: CSRF tokens on every POST. `users.role` and `users.is_active` already exist in the schema, so the admin module can be added without migration. HTTPS must be provided by the web server (Nginx/Apache) in deployment.
