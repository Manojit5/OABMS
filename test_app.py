"""Comprehensive test suite mapped to SRS requirement numbers.  Run:  python test_app.py"""
import os
import re
import tempfile
import unittest

os.environ["OABMS_DB"] = os.path.join(tempfile.mkdtemp(), "test_oabms.db")
import app as oabms  # noqa: E402


def extract_csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf" value="([0-9a-f]+)"', html)
    if not m:
        raise AssertionError(f"CSRF token not found on {path}")
    return m.group(1)


class OabmsTestCase(unittest.TestCase):
    def setUp(self):
        oabms.app.config["TESTING"] = True
        db_dir = tempfile.mkdtemp()
        oabms.app.config["DATABASE"] = os.path.join(db_dir, "test.db")
        oabms.init_db()
        self.c = oabms.app.test_client()

    def post(self, path, data, page="/login", client=None, follow_redirects=True):
        c = client or self.c
        payload = dict(data, csrf=extract_csrf(c, page))
        return c.post(path, data=payload, follow_redirects=follow_redirects)

    def register(self, name="Asha", email="a@x.com", pw="password1", confirm=None, client=None):
        if confirm is None:
            confirm = pw
        return self.post(
            "/register",
            {"name": name, "email": email, "password": pw, "confirm": confirm},
            page="/register",
            client=client,
        )

    def login(self, email="a@x.com", pw="password1", client=None, path="/login", follow_redirects=True):
        return self.post(
            path,
            {"email": email, "password": pw},
            page="/login",
            client=client,
            follow_redirects=follow_redirects,
        )

    def add_contact(self, client=None, **kw):
        d = {"name": "Ravi", "phone": "9830012345", "email": "", "group_id": ""}
        d.update(kw)
        return self.post("/contacts/new", d, page="/contacts/new", client=client)

    def test_access_control_and_auth(self):
        # 3.2.1.3 access control on protected routes
        for route in ["/", "/contacts/new", "/contacts/1", "/contacts/1/edit", "/contacts/1/delete", "/groups"]:
            r = self.c.get(route, follow_redirects=False)
            self.assertEqual(r.status_code, 302, f"Expected redirect for {route}")
            self.assertIn("/login", r.headers["Location"])

        # 3.2.1.1 / 3.2.1.1.1 registration validation
        self.assertIn("Enter your name", self.register(name="   ").get_data(as_text=True))
        self.assertIn("100 characters", self.register(name="A" * 101).get_data(as_text=True))
        self.assertIn("valid email", self.register(email="bad").get_data(as_text=True))
        self.assertIn("valid email", self.register(email="a@b..com").get_data(as_text=True))
        self.assertIn("254 characters", self.register(email="a" * 249 + "@x.com").get_data(as_text=True))
        self.assertIn("at least 8", self.register(pw="short").get_data(as_text=True))
        self.assertIn("do not match", self.register(confirm="different").get_data(as_text=True))

        # Successful registration + duplicate email check (case-insensitive)
        self.assertIn("Account created", self.register().get_data(as_text=True))
        self.assertIn("already exists", self.register(email="A@X.COM").get_data(as_text=True))

        # Password is stored hashed
        db = oabms.sqlite3.connect(oabms.app.config["DATABASE"])
        pw_hash = db.execute("SELECT password_hash FROM users WHERE email = 'a@x.com'").fetchone()[0]
        db.close()
        self.assertNotIn("password1", pw_hash)

        # 3.2.1.2 login failures & success
        self.assertIn("Incorrect email or password", self.login(pw="wrongwrong").get_data(as_text=True))
        self.assertIn("Incorrect email or password", self.login(email="nobody@x.com").get_data(as_text=True))
        self.assertIn("Your address book is empty", self.login().get_data(as_text=True))

        # Logged-in user visiting /login or /register redirects to /
        self.assertEqual(self.c.get("/login", follow_redirects=False).status_code, 302)
        self.assertEqual(self.c.get("/register", follow_redirects=False).status_code, 302)

        # Logout
        r = self.post("/logout", {}, page="/")
        self.assertIn("You are logged out", r.get_data(as_text=True))

        # Open-redirect protection on ?next=
        r = self.login(path="/login?next=//evil.com", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/")
        self.post("/logout", {}, page="/")

        r = self.login(path="/login?next=/\\evil.com", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/")
        self.post("/logout", {}, page="/")

        r = self.login(path="/login?next=/groups", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/groups")

    def test_deactivated_user_blocked(self):
        self.register()
        self.login()
        db = oabms.sqlite3.connect(oabms.app.config["DATABASE"])
        db.execute("UPDATE users SET is_active = 0 WHERE email = 'a@x.com'")
        db.commit()
        db.close()

        # Active session invalidated mid-session
        r = self.c.get("/", follow_redirects=True)
        self.assertIn("Log in to open", r.get_data(as_text=True))

        # Subsequent login blocked
        r = self.login()
        self.assertIn("deactivated", r.get_data(as_text=True))

    def test_csrf_protection(self):
        self.register()
        self.login()
        # Missing CSRF token -> 400
        self.assertEqual(self.c.post("/groups", data={"name": "Friends"}).status_code, 400)
        self.assertEqual(self.c.post("/contacts/new", data={"name": "X", "phone": "9830012345"}).status_code, 400)
        # Wrong CSRF token -> 400
        self.assertEqual(self.c.post("/groups", data={"name": "Friends", "csrf": "deadbeef"}).status_code, 400)

    def test_contacts_crud_validation_and_duplicates(self):
        self.register()
        self.login()

        # Validation errors
        self.assertIn("Enter a name", self.add_contact(name="").get_data(as_text=True))
        self.assertIn("100 characters", self.add_contact(name="X" * 101).get_data(as_text=True))
        self.assertIn("phone number or an email", self.add_contact(phone="", email="").get_data(as_text=True))
        self.assertIn("Use digits only", self.add_contact(phone="abc").get_data(as_text=True))
        self.assertIn("7 to 15 digits", self.add_contact(phone="12345").get_data(as_text=True))
        self.assertIn("7 to 15 digits", self.add_contact(phone="1" * 16).get_data(as_text=True))
        self.assertIn("name@example.com", self.add_contact(phone="", email="bad@x..com").get_data(as_text=True))
        self.assertIn("254 characters", self.add_contact(phone="", email="a" * 249 + "@x.com").get_data(as_text=True))
        self.assertIn("does not exist", self.add_contact(group_id="999").get_data(as_text=True))

        # Add valid contact
        r = self.add_contact(name="Ravi", phone="+91 98300 12345", email="ravi@example.com")
        self.assertIn("Added Ravi", r.get_data(as_text=True))

        # Duplicate detection by normalized phone and case-insensitive email
        self.assertIn("duplicate", self.add_contact(name="Ravi 2", phone="9830012345", email="").get_data(as_text=True))
        self.assertIn("duplicate", self.add_contact(name="Ravi 3", phone="", email="RAVI@EXAMPLE.COM").get_data(as_text=True))

        # Add second contact
        self.assertIn("Added Sita", self.add_contact(name="Sita", phone="", email="sita@x.org").get_data(as_text=True))

        # Editing contact 1 with its own phone/email should NOT trigger duplicate
        r = self.post("/contacts/1/edit", {"name": "Ravi Kumar", "phone": "+91 98300 12345", "email": "ravi@example.com", "group_id": ""}, page="/contacts/1/edit")
        self.assertIn("Contact updated", r.get_data(as_text=True))

        # Editing contact 1 to Sita's email SHOULD trigger duplicate
        r = self.post("/contacts/1/edit", {"name": "Ravi Kumar", "phone": "", "email": "sita@x.org", "group_id": ""}, page="/contacts/1/edit")
        self.assertIn("duplicate", r.get_data(as_text=True))

        # View contact & clickable tel/mailto links
        h = self.c.get("/contacts/1").get_data(as_text=True)
        self.assertIn("Ravi Kumar", h)
        self.assertIn('href="tel:+919830012345"', h)
        self.assertIn('href="mailto:ravi@example.com"', h)

        # 404 for missing contact
        self.assertEqual(self.c.get("/contacts/999").status_code, 404)

        # Delete cancel + confirm
        r = self.post("/contacts/2/delete", {"confirm_delete": "no"}, page="/contacts/2/delete")
        self.assertIn("Delete cancelled", r.get_data(as_text=True))
        self.assertIn("Sita", self.c.get("/contacts/2").get_data(as_text=True))

        r = self.post("/contacts/2/delete", {"confirm_delete": "yes"}, page="/contacts/2/delete")
        self.assertIn("Deleted Sita", r.get_data(as_text=True))
        self.assertEqual(self.c.get("/contacts/2").status_code, 404)

    def test_groups_and_search_filter_sort(self):
        self.register()
        self.login()

        # Group validation & creation
        self.assertIn("Enter a group name", self.post("/groups", {"name": "  "}, page="/groups").get_data(as_text=True))
        self.assertIn("50 characters", self.post("/groups", {"name": "G" * 51}, page="/groups").get_data(as_text=True))
        self.assertIn("created", self.post("/groups", {"name": "College"}, page="/groups").get_data(as_text=True))
        self.assertIn("already have", self.post("/groups", {"name": "college"}, page="/groups").get_data(as_text=True))
        self.assertIn("created", self.post("/groups", {"name": "Work"}, page="/groups").get_data(as_text=True))

        # Rename validation & duplicate check
        self.assertIn("1 to 50 characters", self.post("/groups/1/rename", {"name": ""}, page="/groups").get_data(as_text=True))
        self.assertIn("already have", self.post("/groups/1/rename", {"name": "work"}, page="/groups").get_data(as_text=True))
        self.assertIn("Group renamed", self.post("/groups/1/rename", {"name": "Friends"}, page="/groups").get_data(as_text=True))

        # Contacts across groups
        self.add_contact(name="Sita", phone="", email="sita@x.org", group_id="1")
        self.add_contact(name="Mohan", phone="9000011111", email="", group_id="")
        self.add_contact(name="Amit_100%", phone="9830012345", email="amit@work.io", group_id="2")

        # Assign group from contact view
        r = self.post("/contacts/2/assign", {"group_id": "1"}, page="/contacts/2")
        self.assertIn("Group updated", r.get_data(as_text=True))
        r = self.post("/contacts/2/assign", {"group_id": ""}, page="/contacts/2")
        self.assertIn("Group updated", r.get_data(as_text=True))

        # 3.2.4 search / filter / sort
        h = self.c.get("/?q=983").get_data(as_text=True)
        self.assertIn("Amit_100%", h)
        self.assertNotIn("Mohan", h)

        h = self.c.get("/?q=SITA@").get_data(as_text=True)
        self.assertIn("Sita", h)

        # Literal % and _ in search
        h = self.c.get("/?q=%25").get_data(as_text=True)
        self.assertIn("Amit_100%", h)
        self.assertNotIn("Mohan", h)

        h = self.c.get("/?q=_100").get_data(as_text=True)
        self.assertIn("Amit_100%", h)
        self.assertNotIn("Sita", h)

        self.assertIn("No matching", self.c.get("/?q=zzz").get_data(as_text=True))

        # Group filter & ungrouped count
        h = self.c.get("/?group=1").get_data(as_text=True)
        self.assertIn("Sita", h)
        self.assertNotIn("Mohan", h)

        h = self.c.get("/?group=none").get_data(as_text=True)
        self.assertIn("Mohan", h)
        self.assertNotIn("Sita", h)

        # Sort A-Z and Z-A
        h = self.c.get("/?sort=za").get_data(as_text=True)
        self.assertLess(h.index("Sita"), h.index("Mohan"))
        self.assertLess(h.index("Mohan"), h.index("Amit_100%"))

        h = self.c.get("/?sort=az").get_data(as_text=True)
        self.assertLess(h.index("Amit_100%"), h.index("Mohan"))
        self.assertLess(h.index("Mohan"), h.index("Sita"))

        # Group delete cancel + confirm (contacts kept as ungrouped)
        r = self.post("/groups/1/delete", {"confirm_delete": "no"}, page="/groups/1/delete")
        self.assertIn("Delete cancelled", r.get_data(as_text=True))

        r = self.post("/groups/1/delete", {"confirm_delete": "yes"}, page="/groups/1/delete")
        self.assertIn("now ungrouped", r.get_data(as_text=True))
        h = self.c.get("/?group=none").get_data(as_text=True)
        self.assertIn("Sita", h)
        self.assertIn("Mohan", h)

    def test_cross_user_isolation(self):
        # User 1 creates group and contact
        self.register(email="u1@x.com")
        self.login(email="u1@x.com")
        self.post("/groups", {"name": "U1Group"}, page="/groups")
        self.add_contact(name="U1Contact", phone="9830012345", group_id="1")

        # User 2 logs in with separate client
        c2 = oabms.app.test_client()
        self.register(name="Bob", email="u2@x.com", client=c2)
        self.login(email="u2@x.com", client=c2)

        self.assertNotIn("U1Contact", c2.get("/").get_data(as_text=True))
        self.assertEqual(c2.get("/contacts/1").status_code, 403)
        self.assertEqual(c2.get("/contacts/1/edit").status_code, 403)
        self.assertEqual(self.post("/contacts/1/delete", {"confirm_delete": "yes"}, page="/", client=c2).status_code, 403)
        self.assertEqual(self.post("/contacts/1/assign", {"group_id": ""}, page="/", client=c2).status_code, 403)
        self.assertEqual(self.post("/groups/1/rename", {"name": "Hijack"}, page="/", client=c2).status_code, 403)
        self.assertEqual(c2.get("/groups/1/delete").status_code, 403)

        # User 2 cannot assign their own contact to User 1's group
        r = self.add_contact(name="U2Contact", phone="9000011111", group_id="1", client=c2)
        self.assertIn("does not exist", r.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
