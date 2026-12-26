<?php
// Test fixture for rule: hardcoded-secret-define  (NOT production code)
// All literal values below are OBVIOUS FAKES — not real credentials.

// ruleid: hardcoded-secret-define
define('API_SECRET', 'REDACTED_FAKE_SECRET');

// ruleid: hardcoded-secret-define
define('APP_KEY', 'REDACTED_FAKE_KEY');

// ruleid: hardcoded-secret-define
$db_password = 'REDACTED_FAKE_SECRET';

// ruleid: hardcoded-secret-define
define("AUTH_TOKEN", "REDACTED_FAKE");
// ruleid: hardcoded-secret-define
const DB_PASSWORD = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$password = "REDACTED_FAKE";
// ruleid: hardcoded-secret-define
$AUTH_TOKEN = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$this->smtpPassword = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$config['db']['passwd'] = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$password_admin = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$password = 'REDACTED \' FAKE';

class Settings {
    // ruleid: hardcoded-secret-define
    const API_KEY = 'REDACTED_FAKE';
    // ruleid: hardcoded-secret-define
    private const AUTH_TOKEN = "REDACTED_FAKE";
    // ruleid: hardcoded-secret-define
    private $password = 'REDACTED_FAKE';
    // ruleid: hardcoded-secret-define
    protected static ?string $clientSecret = 'REDACTED_FAKE';
    // ok: hardcoded-secret-define
    const TABLE = 'users';
    // ok: hardcoded-secret-define
    private $secret;
}

$settings = [
    'host' => 'db.example.com',
    // ruleid: hardcoded-secret-define
    'password' => 'REDACTED_FAKE',
    // ruleid: hardcoded-secret-define
    "API_KEY" => "REDACTED_FAKE",
    // ok: hardcoded-secret-define
    'token' => getenv('TOKEN'),
    // ok: hardcoded-secret-define
    'secret' => '',
    // ok: hardcoded-secret-define
    'db_password' => $_ENV['DB_PASSWORD'] ?? '',
];
// ruleid: hardcoded-secret-define
connect(array('user' => 'app', 'pwd' => 'REDACTED_FAKE'));

// Labels, messages and form rules are no secrets.
$form = [
    // ok: hardcoded-secret-define
    'password' => 'required|min:12',
    // ok: hardcoded-secret-define
    'password' => 'Enter your password',
    // ok: hardcoded-secret-define
    'password_label' => 'Password',
    // ok: hardcoded-secret-define
    'token_url' => '/oauth/token',
];
// ok: hardcoded-secret-define
$passwordError = 'Wrong password';

// A name that only has such a word in it, and a list that hides a password.
// ok: hardcoded-secret-define
const EVENT_TOKEN_CREATED = 'token.created';
// ok: hardcoded-secret-define
$jobs[$token]['state'] = 'done';
// ok: hardcoded-secret-define
$secretary = 'Robin';
// ok: hardcoded-secret-define
$fields = ['csrf_token' => 'csrf_token'];
// ok: hardcoded-secret-define
$hidden = strtr($text, [$password => 'hidden-value']);
// ruleid: hardcoded-secret-define
$api_token_prod = 'REDACTED_FAKE';

// Placeholders, empty values, and values from elsewhere.
// ok: hardcoded-secret-define
$password = '';
// ok: hardcoded-secret-define
$password = 'changeme';
// ok: hardcoded-secret-define
$api_key = '<your key here>';
// ok: hardcoded-secret-define
define('API_KEY', 'YOUR_API_KEY');
// ok: hardcoded-secret-define
$secret = 'xxxxxxxx';
// ok: hardcoded-secret-define
$token = '${API_TOKEN}';
// ok: hardcoded-secret-define
$password = "$fromVault";
// ruleid: hardcoded-secret-define
$password = '$ecret-REDACTED';
// ok: hardcoded-secret-define
$password = $_SERVER['DB_PASSWORD'];
// ok: hardcoded-secret-define
$password = 'a' . getenv('B') . 'c';

// ok: hardcoded-secret-define
define('API_SECRET', getenv('API_SECRET'));

// ok: hardcoded-secret-define
$db_password = getenv('DB_PW');

// ok: hardcoded-secret-define
define('MAX_UPLOAD_SIZE', 5000000);

// "pass" at the end of a name, and names and texts that only look like it.
// ruleid: hardcoded-secret-define
define('DB_PASS', 'REDACTED_FAKE');
// ruleid: hardcoded-secret-define
$dbPass = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$db_pass = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$dbpass = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$pass = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$this->smtpPass2 = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
$config['db']['pass'] = 'REDACTED_FAKE';
// ruleid: hardcoded-secret-define
connect(['user' => 'app', 'pass' => 'REDACTED_FAKE']);
// ok: hardcoded-secret-define
$bypass = 'cache';
// ok: hardcoded-secret-define
$cacheByPass = 'cache';
// ok: hardcoded-secret-define
$compass = 'north';
// ok: hardcoded-secret-define
const TRESPASS = 'warning';
// ok: hardcoded-secret-define
$firstPass = 'collect the names';
// ok: hardcoded-secret-define
$second_pass = 'write';
// ok: hardcoded-secret-define
$passCount = '0';
// ok: hardcoded-secret-define
$passes = 'two';
// ok: hardcoded-secret-define
$pass_number = '1';
// ok: hardcoded-secret-define
$dbPass = getenv('DB_PASS');

// An array item with a space: a digit or a sign makes it a password, words about one do not.
$accounts = [
    // ruleid: hardcoded-secret-define
    'password' => 'REDACTED FAKE 2024!',
    // ruleid: hardcoded-secret-define
    'db_pass' => 'REDACTED & FAKE',
    // ok: hardcoded-secret-define
    'password' => 'At least 12 characters',
    // ok: hardcoded-secret-define
    'password' => 'required | min:12',
    // ok: hardcoded-secret-define
    'password' => 'varchar(255) NOT NULL',
    // ok: hardcoded-secret-define
    'token' => 'Access token #1',
    // ok: hardcoded-secret-define
    'pass' => 'Mot de passe',
];
