package org.springframework.http;

// Minimal stand-in for Spring's ResponseEntity: just enough for eval/verify (status + body).
public class ResponseEntity<T> {
    public final int status;
    public final T body;

    private ResponseEntity(int status, T body) { this.status = status; this.body = body; }

    public static <T> ResponseEntity<T> ok(T body) { return new ResponseEntity<>(200, body); }
    public static Builder badRequest() { return new Builder(400); }
    public static Builder notFound() { return new Builder(404); }

    public static class Builder {
        private final int status;
        Builder(int status) { this.status = status; }
        public <T> ResponseEntity<T> build() { return new ResponseEntity<>(status, null); }
    }
}
