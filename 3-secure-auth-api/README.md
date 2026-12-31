# Secure Auth API
BCrypt password hashing, 15-minute JWTs, input validation and account lockout after 5 failed logins. Needs Java 17+ and Maven.

    export JWT_SECRET="replace-with-a-random-string-of-32+chars"
    mvn spring-boot:run

    curl -i -X POST localhost:8080/register -H "Content-Type: application/json" -d '{"username":"demo","password":"Str0ngPass!23"}'
    curl -X POST localhost:8080/login -H "Content-Type: application/json" -d '{"username":"demo","password":"Str0ngPass!23"}'
    curl localhost:8080/me -H "Authorization: Bearer <token>"

Next steps: MySQL storage, role-based access, per-IP rate limiting, tests.
