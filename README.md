# Converge — Ruby Demo Application

A sample web application built on the **Converge** framework (a lightweight Ruby/Rack web framework) intentionally containing a wide range of application security vulnerabilities. Designed for validating **SAST (Static Application Security Testing)** tooling such as Checkmarx.

> **WARNING**: This application is deliberately insecure. Do **not** deploy it to any environment accessible from the internet or connect it to real data.

---

## Stack

| Component | Technology |
|-----------|-----------|
| Language | Ruby 3.1 |
| Web framework | Sinatra 2 (branded as Converge) |
| Database | SQLite3 via raw queries |
| Template engine | ERB |
| Auth | Custom JWT + Session cookies |
| XML parsing | Nokogiri, REXML |

---

## Vulnerable Open Source Dependencies

| Package | Version | CVE(s) | Vulnerability |
|---------|---------|--------|---------------|
| `rack` | 1.6.4 | CVE-2015-3225, CVE-2016-2518 | Header injection, Denial of Service |
| `nokogiri` | 1.6.1 | CVE-2013-2877, CVE-2014-8080 | XML External Entity (XXE), DoS |
| `devise` | 3.5.2 | CVE-2015-8314 | Insufficient entropy in remember-me token |
| `activerecord` | 5.2.2 | CVE-2019-5418, CVE-2022-32224 | File disclosure, remote code execution via object injection |
| `paperclip` | 2.7.0 | CVE-2017-0889 | Content-type spoofing / file upload bypass, SSRF |

---

## Vulnerability Index

### A01 — Broken Access Control
| # | File | Description |
|---|------|-------------|
| 1 | `config/application.rb` | CORS wildcard (`*`) allows any origin |
| 2 | `app/controllers/users_controller.rb` | Missing authentication on `/users/:id` profile page |
| 3 | `app/controllers/users_controller.rb` | Missing authorization on role-change endpoint |
| 4 | `app/controllers/posts_controller.rb` | Any user can edit any post (broken object-level auth) |
| 5 | `app/controllers/posts_controller.rb` | Anonymous user can create posts (no auth check) |
| 6 | `app/controllers/admin_controller.rb` | Admin auth check commented out — all requests pass |
| 7 | `app/controllers/api_controller.rb` | Full user list exposed without authentication |
| 8 | `app/models/user.rb` | IDOR — `User.find(id)` accepts arbitrary caller-supplied IDs |
| 9 | `app/controllers/users_controller.rb` | Privilege escalation — user can set their own `role` param |

### A02 — Cryptographic Failures
| # | File | Description |
|---|------|-------------|
| 10 | `app/models/user.rb` | MD5 used for password hashing |
| 11 | `app/models/user.rb` | MD5 again on user creation |
| 12 | `lib/crypto/encryption.rb` | DES encryption (56-bit, broken) |
| 13 | `lib/crypto/encryption.rb` | AES-CBC with static hardcoded IV |
| 14 | `lib/crypto/encryption.rb` | AES-ECB mode — deterministic, leaks patterns |
| 15 | `lib/crypto/encryption.rb` | SHA-1 hashing (weak, collision-prone) |
| 16 | `config/secrets.yml` | Hardcoded AES encryption key and static IV |
| 17 | `app/controllers/application_controller.rb` | Session cookie served without `secure` flag |
| 18 | `app/controllers/application_controller.rb` | Session cookie `httponly: false` — JS accessible |

### A03 — Injection
| # | File | Description |
|---|------|-------------|
| 19 | `app/models/user.rb` | SQL injection in `find_by_username` |
| 20 | `app/models/user.rb` | SQL injection in `authenticate` |
| 21 | `app/models/user.rb` | SQL injection in `search` (ORDER BY) |
| 22 | `app/models/user.rb` | SQL injection in `find_by_email` (LIKE) |
| 23 | `app/models/user.rb` | SQL injection in `create` (INSERT) |
| 24 | `app/models/user.rb` | SQL injection in `update_role` (UPDATE) |
| 25 | `app/models/post.rb` | SQL injection in `search` (full-text) |
| 26 | `app/models/post.rb` | SQL injection in `filter` (dynamic column) |
| 27 | `app/models/post.rb` | SQL injection in `find_by_tag` |
| 28 | `app/models/post.rb` | SQL injection in `create` (INSERT) |
| 29 | `app/models/post.rb` | SQL injection in `update` |
| 30 | `app/models/post.rb` | SQL injection in `paginate` (ORDER BY + LIMIT) |
| 31 | `app/controllers/admin_controller.rb` | SQL injection in admin user search |
| 32 | `app/controllers/api_controller.rb` | SQL injection via JSON body field |
| 33 | `app/controllers/posts_controller.rb` | SQL injection via sort/page/limit params |
| 34 | `app/controllers/admin_controller.rb` | OS command injection via backtick execution |
| 35 | `app/controllers/admin_controller.rb` | OS command injection via `system()` |
| 36 | `app/controllers/admin_controller.rb` | OS command injection via `Open3.capture3` |
| 37 | `app/controllers/admin_controller.rb` | OS command injection in `mail` subject |
| 38 | `app/controllers/files_controller.rb` | OS command injection in file conversion |
| 39 | `app/controllers/api_controller.rb` | OS command injection in `/api/v1/ping` |
| 40 | `lib/ldap/directory.rb` | LDAP injection in authentication filter |
| 41 | `lib/ldap/directory.rb` | LDAP injection in user search |
| 42 | `lib/ldap/directory.rb` | LDAP injection in group lookup |
| 43 | `lib/xml/parser.rb` | XPath injection in user lookup |
| 44 | `lib/xml/parser.rb` | XPath injection in node search |
| 45 | `app/controllers/api_controller.rb` | Server-side template injection via ERB |
| 46 | `app/controllers/api_controller.rb` | Remote code execution via `eval()` |
| 47 | `app/helpers/template_helper.rb` | Template injection via `ERB.new(user_content)` |
| 48 | `app/helpers/template_helper.rb` | Regex injection via user-supplied pattern |

### A04 — Insecure Design
| # | File | Description |
|---|------|-------------|
| 49 | `app/controllers/users_controller.rb` | No brute-force rate limiting on login |
| 50 | `app/controllers/application_controller.rb` | CSRF protection completely absent |
| 51 | `app/views/login.erb` | No CSRF hidden token in login form |
| 52 | `app/views/register.erb` | No CSRF hidden token in registration form |
| 53 | `app/controllers/posts_controller.rb` | No CSRF check on post creation |

### A05 — Security Misconfiguration
| # | File | Description |
|---|------|-------------|
| 54 | `config/application.rb` | Debug/dump errors enabled in production |
| 55 | `config/application.rb` | Session never expires (`expire_after: nil`) |
| 56 | `config/application.rb` | Missing security headers (X-Frame-Options, CSP, HSTS) |
| 57 | `config.ru` | Global `$DEBUG = true` in all environments |
| 58 | `lib/ldap/directory.rb` | LDAP over plaintext (port 389, no TLS) |
| 59 | `app/views/login.erb` | Debug block always visible — leaks session & params |
| 60 | `app/controllers/admin_controller.rb` | Full `ENV` dump served to admin dashboard |

### A06 — Vulnerable and Outdated Components
| # | Package | CVE | Description |
|---|---------|-----|-------------|
| 61 | `rack 1.6.4` | CVE-2015-3225 | Header injection |
| 62 | `nokogiri 1.6.1` | CVE-2013-2877 | XXE / DoS |
| 63 | `devise 3.5.2` | CVE-2015-8314 | Weak token entropy |
| 64 | `activerecord 5.2.2` | CVE-2019-5418 | File disclosure |
| 65 | `paperclip 2.7.0` | CVE-2017-0889 | File upload bypass |

### A07 — Identification and Authentication Failures
| # | File | Description |
|---|------|-------------|
| 66 | `lib/auth/authentication.rb` | JWT `none` algorithm accepted — signature bypass |
| 67 | `lib/auth/authentication.rb` | No JWT expiration enforced |
| 68 | `lib/auth/authentication.rb` | Weak hardcoded JWT secret |
| 69 | `app/controllers/users_controller.rb` | Session fixation — no session ID rotation on login |
| 70 | `app/controllers/users_controller.rb` | Incomplete session teardown on logout |
| 71 | `app/models/user.rb` | Insecure random API token (`rand()`) |
| 72 | `lib/crypto/encryption.rb` | Insecure random token generation |

### A08 — Software and Data Integrity Failures
| # | File | Description |
|---|------|-------------|
| 73 | `app/controllers/admin_controller.rb` | Insecure deserialization via `Marshal.load` |
| 74 | `app/controllers/admin_controller.rb` | Insecure deserialization via `YAML.load` |
| 75 | `app/controllers/api_controller.rb` | Insecure deserialization via `YAML.load` |
| 76 | `app/controllers/api_controller.rb` | Insecure deserialization via `Marshal.load` |

### A09 — Security Logging and Monitoring Failures
| # | File | Description |
|---|------|-------------|
| 77 | `app/controllers/users_controller.rb` | Password logged in plaintext |
| 78 | `db/schema.rb` | Session tokens stored in plaintext DB |
| 79 | `db/schema.rb` | Reset tokens stored in plaintext DB |
| 80 | `db/schema.rb` | Audit logs may capture sensitive param data |

### A10 — Server-Side Request Forgery (SSRF)
| # | File | Description |
|---|------|-------------|
| 81 | `app/controllers/api_controller.rb` | SSRF via `/api/v1/fetch` — arbitrary URL fetched |
| 82 | `app/controllers/api_controller.rb` | SSRF via `/api/v1/webhook` — outbound to arbitrary endpoint |

### Additional: XSS
| # | File | Description |
|---|------|-------------|
| 83 | `app/controllers/application_controller.rb` | Global `escape_html: false` — XSS across all views |
| 84 | `app/controllers/users_controller.rb` | Reflected XSS in login error message |
| 85 | `app/controllers/posts_controller.rb` | Reflected XSS in search results page |
| 86 | `app/controllers/posts_controller.rb` | Stored XSS — post body rendered unescaped |
| 87 | `app/views/login.erb` | Reflected XSS in username input value |
| 88 | `app/views/login.erb` | XSS in error message param |
| 89 | `app/views/login.erb` | XSS via `redirect_to` hidden field |
| 90 | `app/helpers/template_helper.rb` | XSS in `display_username` |
| 91 | `app/helpers/template_helper.rb` | XSS in `display_error` |
| 92 | `app/helpers/template_helper.rb` | XSS via `href` in `build_link` |
| 93 | `app/helpers/template_helper.rb` | XSS via `onclick` in `render_button` |

### Additional: Sensitive Data Exposure / Hardcoded Secrets
| # | File | Description |
|---|------|-------------|
| 94 | `config/database.yml` | Hardcoded database credentials (dev, test, prod) |
| 95 | `config/secrets.yml` | Hardcoded JWT secret |
| 96 | `config/secrets.yml` | Hardcoded AWS access/secret keys |
| 97 | `config/secrets.yml` | Hardcoded Stripe live API key |
| 98 | `config/secrets.yml` | Hardcoded encryption key and IV |
| 99 | `lib/auth/authentication.rb` | Hardcoded internal API key |
| 100 | `lib/ldap/directory.rb` | Hardcoded LDAP bind credentials |
| 101 | `app/controllers/admin_controller.rb` | Hardcoded admin backdoor password |
| 102 | `app/controllers/users_controller.rb` | User password hash exposed in profile response |
| 103 | `app/controllers/admin_controller.rb` | Stack trace returned to client |

### Additional: Path Traversal / File Operations
| # | File | Description |
|---|------|-------------|
| 104 | `app/controllers/files_controller.rb` | Path traversal on file read |
| 105 | `app/controllers/files_controller.rb` | Path traversal on file download |
| 106 | `app/controllers/files_controller.rb` | Path traversal on file write |
| 107 | `app/controllers/files_controller.rb` | File upload with no type validation |
| 108 | `app/controllers/files_controller.rb` | Uploaded file stored in web-accessible directory |
| 109 | `app/controllers/files_controller.rb` | Path traversal in directory listing |
| 110 | `app/controllers/admin_controller.rb` | Path traversal in log file reader |
| 111 | `app/controllers/files_controller.rb` | Local file inclusion via `eval(File.read(...))` |

### Additional: XML
| # | File | Description |
|---|------|-------------|
| 112 | `lib/xml/parser.rb` | XXE via Nokogiri (no NOENT/NONET flags) |
| 113 | `lib/xml/parser.rb` | XXE via REXML |
| 114 | `lib/xml/parser.rb` | XML Bomb / Billion Laughs (no entity limit) |
| 115 | `app/controllers/api_controller.rb` | XXE via Nokogiri in API endpoint |
| 116 | `app/controllers/api_controller.rb` | XXE via REXML in API endpoint |

### Additional: Open Redirect
| # | File | Description |
|---|------|-------------|
| 117 | `app/controllers/users_controller.rb` | Open redirect via `redirect_to` param |
| 118 | `app/controllers/api_controller.rb` | Open redirect via `/api/v1/redirect` |

### Additional: Denial of Service
| # | File | Description |
|---|------|-------------|
| 119 | `app/controllers/api_controller.rb` | ReDoS — catastrophically backtracking regex |
| 120 | `app/helpers/template_helper.rb` | ReDoS — user-supplied regex compiled via `Regexp.new` |

---

## Running Locally

```bash
bundle install
bundle exec rackup config.ru -p 4567
```

Application will start at `http://localhost:4567`.

---

## Project Structure

```
converge-app/
├── Gemfile                          # 5 vulnerable dependencies
├── config.ru                        # Rack entry point
├── config/
│   ├── application.rb               # Sinatra/Converge app config
│   ├── database.yml                 # Hardcoded DB credentials
│   └── secrets.yml                  # Hardcoded secrets & API keys
├── app/
│   ├── controllers/
│   │   ├── application_controller.rb
│   │   ├── users_controller.rb
│   │   ├── posts_controller.rb
│   │   ├── admin_controller.rb
│   │   ├── files_controller.rb
│   │   └── api_controller.rb
│   ├── models/
│   │   ├── database.rb
│   │   ├── user.rb
│   │   └── post.rb
│   ├── views/
│   │   ├── login.erb
│   │   └── register.erb
│   └── helpers/
│       └── template_helper.rb
├── lib/
│   ├── auth/authentication.rb
│   ├── crypto/encryption.rb
│   ├── xml/parser.rb
│   └── ldap/directory.rb
└── db/
    └── schema.rb
```
