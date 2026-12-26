# Test fixture for rule: py-hardcoded-secret  (NOT production code)
# All literal values below are OBVIOUS FAKES — not real credentials.

# ruleid: py-hardcoded-secret
PASSWORD = "REDACTED_FAKE"

# ruleid: py-hardcoded-secret
api_key = "REDACTED_FAKE_KEY"

# ruleid: py-hardcoded-secret
AUTH_TOKEN = "REDACTED_FAKE"

# ruleid: py-hardcoded-secret
db_password: str = 'REDACTED_FAKE'

# ruleid: py-hardcoded-secret
app.config["SECRET_KEY"] = "REDACTED_FAKE"

settings = {
    "host": "db.example.com",
    # ruleid: py-hardcoded-secret
    "password": "REDACTED_FAKE",
    # ruleid: py-hardcoded-secret
    'AUTH_TOKEN': 'REDACTED_FAKE',
    # ok: py-hardcoded-secret
    "secret": os.environ["SECRET"],
    # ok: py-hardcoded-secret
    "token": "",
    # ok: py-hardcoded-secret
    "password": "Enter your password",
}


class Settings:
    # ruleid: py-hardcoded-secret
    API_SECRET = "REDACTED_FAKE"

    def __init__(self):
        # ruleid: py-hardcoded-secret
        self.smtp_password = "REDACTED_FAKE"
        # ok: py-hardcoded-secret
        self.password = None


# ok: py-hardcoded-secret
password = "changeme"
# ok: py-hardcoded-secret
API_KEY = "<your-api-key>"
# ok: py-hardcoded-secret
token = "xxxx"
# ok: py-hardcoded-secret
password_label = "Password"
# ok: py-hardcoded-secret
token = f"{prefix}{value}"

# ok: py-hardcoded-secret
PASSWORD = os.getenv("APP_PASSWORD")

# ok: py-hardcoded-secret
api_key = os.environ["API_KEY"]

# ok: py-hardcoded-secret
api_key = ""

# ok: py-hardcoded-secret
secret = load_secret_from_vault()

# "pass" at the end of a name, and an item with a space.
# ruleid: py-hardcoded-secret
DB_PASS = "REDACTED_FAKE"
# ruleid: py-hardcoded-secret
dbPass = "REDACTED_FAKE"
# ruleid: py-hardcoded-secret
connect({"user": "app", "db_pass": "REDACTED_FAKE"})
# ruleid: py-hardcoded-secret
connect({"password": "REDACTED FAKE 2024!"})
# ok: py-hardcoded-secret
bypass = "cache"
# ok: py-hardcoded-secret
compass = "north"
# ok: py-hardcoded-secret
last_pass = "write"
# ok: py-hardcoded-secret
pass_count = "0"
# ok: py-hardcoded-secret
form = {"password": "At least 12 characters"}
