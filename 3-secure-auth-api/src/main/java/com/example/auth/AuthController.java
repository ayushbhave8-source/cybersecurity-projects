package com.example.auth;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class AuthController {
    record Credentials(@Pattern(regexp = "[a-zA-Z0-9_]{3,20}") @NotNull String username,
                       @Size(min = 10, max = 64) @NotNull String password) {}
    record Attempts(int count, Instant last) {}

    // In memory to keep the demo small; restart clears it
    private final Map<String, String> users = new ConcurrentHashMap<>();
    private final Map<String, Attempts> failed = new ConcurrentHashMap<>();
    private final BCryptPasswordEncoder encoder;
    private final JwtEncoder jwt;

    AuthController(BCryptPasswordEncoder encoder, JwtEncoder jwt) { this.encoder = encoder; this.jwt = jwt; }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    void register(@Valid @RequestBody Credentials c) {
        if (users.putIfAbsent(c.username(), encoder.encode(c.password())) != null)
            throw new ResponseStatusException(HttpStatus.CONFLICT);
    }

    @PostMapping("/login")
    Map<String, String> login(@Valid @RequestBody Credentials c) {
        Attempts a = failed.get(c.username());
        if (a != null && a.count() >= 5 && a.last().plusSeconds(900).isAfter(Instant.now()))
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        String hash = users.get(c.username());
        if (hash == null || !encoder.matches(c.password(), hash)) {
            failed.merge(c.username(), new Attempts(1, Instant.now()),
                (old, n) -> new Attempts(old.count() + 1, n.last()));
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        failed.remove(c.username());
        var claims = JwtClaimsSet.builder().subject(c.username())
            .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(900)).build();
        var header = JwsHeader.with(MacAlgorithm.HS256).build();
        return Map.of("token", jwt.encode(JwtEncoderParameters.from(header, claims)).getTokenValue());
    }

    @GetMapping("/me")
    Map<String, String> me(Authentication auth) { return Map.of("user", auth.getName()); }
}
