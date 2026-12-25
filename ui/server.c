/* Serveur web local en C (remplace ui/server.py). A lancer depuis la racine du projet. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "rsa.h"
#include "file_handler.h"
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int SOCKET;
#define closesocket close
#endif

#define PORT 8765
#define MAX_REQ (20 * 1024 * 1024)
#define TMP_IN "ui_input.tmp"
#define TMP_OUT "ui_output.tmp"
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void send_all(SOCKET s, const char *p, size_t len) {
    while (len > 0) {
        int k = send(s, p, (int)len, 0);
        if (k <= 0) return;
        p += k; len -= k;
    }
}

static void reply(SOCKET s, const char *status, const char *type, const char *body, size_t len) {
    char h[256];
    int k = snprintf(h, sizeof h, "HTTP/1.1 %s\r\nContent-Type: %s; charset=utf-8\r\n"
        "Content-Length: %zu\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", status, type, len);
    send_all(s, h, k);
    send_all(s, body, len);
}

static void json(SOCKET s, const char *body) {
    reply(s, "200 OK", "application/json", body, strlen(body));
}

static void error(SOCKET s, const char *msg) {
    char b[256];
    snprintf(b, sizeof b, "{\"ok\":false,\"error\":\"%s\"}", msg);
    reply(s, "400 Bad Request", "application/json", b, strlen(b));
}

static unsigned char *read_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    rewind(f);
    unsigned char *buf = malloc(size + 1);
    if (buf) { *len = fread(buf, 1, size, f); buf[*len] = 0; }
    fclose(f);
    return buf;
}

static int read_key(const char *path, u64 *n, u64 *x) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int ok = fscanf(f, "%llu %llu", n, x) == 2 && *n >= 2;
    fclose(f);
    return ok;
}

static void keys_json(char *out, size_t size) {
    u64 n, x;
    char pub[96] = "null", priv[96] = "null";
    if (read_key("public.key", &n, &x)) snprintf(pub, sizeof pub, "{\"n\":%llu,\"e\":%llu}", n, x);
    if (read_key("private.key", &n, &x)) snprintf(priv, sizeof priv, "{\"n\":%llu,\"d\":%llu}", n, x);
    snprintf(out, size, "{\"public\":%s,\"private\":%s}", pub, priv);
}

static u64 random_prime(void) {          /* nombre premier entre 17 et 127 */
    for (;;) {
        u64 c = 17 + rand() % 111, i = 2;
        while (i * i <= c && c % i) i++;
        if (i * i > c) return c;
    }
}

static int save_key(const char *path, u64 n, u64 x) {
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    fprintf(f, "%llu %llu\n", n, x);
    return fclose(f) == 0;
}

static void generate(SOCKET s) {
    u64 p, q, n, phi, e;
    do { p = random_prime(); q = random_prime(); n = calculer_n(p, q); } while (p == q || n < 256);
    phi = calculer_phi(p, q);
    e = choisir_e(phi);
    long long d = inverse_mod(e, phi);
    if (!e || d < 0 || !save_key("public.key", n, e) || !save_key("private.key", n, d)) {
        error(s, "Generation des cles impossible");
        return;
    }
    char keys[256], body[320];
    keys_json(keys, sizeof keys);
    snprintf(body, sizeof body, "{\"ok\":true,\"project_keys\":%s}", keys);
    json(s, body);
}

/* Valeur d'une chaine JSON simple : "cle":"valeur" */
static const char *field(const char *body, const char *key, size_t *len) {
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(body, pat);
    if (!p) return NULL;
    p += strlen(pat);
    const char *end = p;
    while (*end && *end != '"') end += (*end == '\\' && end[1]) ? 2 : 1;
    *len = end - p;
    return p;
}

static void crypt_file(SOCKET s, const char *body, int enc) {
    size_t blen = 0, nlen = 0, inlen = 0, outlen = 0, j = 0;
    const char *b64 = field(body, "content_b64", &blen);
    const char *name = field(body, "filename", &nlen);
    u64 n, x;
    if (!b64 || !name || nlen > 200) { error(s, "Requete invalide"); return; }
    if (!read_key(enc ? "public.key" : "private.key", &n, &x)) { error(s, "Fichier de cle introuvable"); return; }

    unsigned char *in = malloc(blen * 3 / 4 + 4);
    if (!in) { error(s, "Memoire insuffisante"); return; }
    unsigned int acc = 0;
    int bits = 0;
    for (size_t i = 0; i < blen; i++) {
        const char *c = strchr(B64, b64[i]);
        if (!c || !*c) continue;
        acc = (acc << 6) | (unsigned)(c - B64);
        if ((bits += 6) >= 8) in[inlen++] = acc >> (bits -= 8);
    }
    if (!enc && inlen % 8) { free(in); error(s, "Fichier chiffre invalide"); return; }

    FILE *f = fopen(TMP_IN, "wb");
    if (!f) { free(in); error(s, "Ecriture impossible"); return; }
    fwrite(in, 1, inlen, f);
    fclose(f);
    size_t overflow = 0;
    for (size_t i = 0; enc && i < inlen; i++) overflow += in[i] >= n;
    free(in);

    clock_t t0 = clock();
    int ok = enc ? chiffrer_fichier(TMP_IN, TMP_OUT, x, n) : dechiffrer_fichier(TMP_IN, TMP_OUT, x, n);
    double ms = (clock() - t0) * 1000.0 / CLOCKS_PER_SEC;
    unsigned char *out = ok ? read_file(TMP_OUT, &outlen) : NULL;
    remove(TMP_IN);
    remove(TMP_OUT);
    if (!out) { error(s, "Echec du traitement"); return; }

    char outname[256];
    if (enc) snprintf(outname, sizeof outname, "%.*s.enc", (int)nlen, name);
    else if (nlen > 4 && !strncmp(name + nlen - 4, ".enc", 4)) snprintf(outname, sizeof outname, "%.*s", (int)nlen - 4, name);
    else snprintf(outname, sizeof outname, "decrypted_%.*s", (int)nlen, name);

    /* apercu du texte dechiffre */
    size_t plen = outlen < 512 ? outlen : 512;
    int is_text = !enc;
    for (size_t i = 0; i < plen; i++)
        if (out[i] < 32 && out[i] != '\n' && out[i] != '\r' && out[i] != '\t') is_text = 0;

    char *res = malloc((outlen + 2) / 3 * 4 + plen * 2 + 1024);
    if (!res) { free(out); error(s, "Memoire insuffisante"); return; }
    j = sprintf(res, "{\"ok\":true,\"output_filename\":\"%s\",\"input_size\":%zu,\"output_size\":%zu,"
        "\"elapsed_ms\":%.2f,\"overflow_count\":%zu,\"n_used\":%llu,\"is_text\":%s,\"text_preview\":\"",
        outname, inlen, outlen, ms, overflow, n, is_text ? "true" : "false");
    for (size_t i = 0; is_text && i < plen; i++) {
        unsigned char c = out[i];
        if (c == '"' || c == '\\') { res[j++] = '\\'; res[j++] = c; }
        else if (c == '\n') { res[j++] = '\\'; res[j++] = 'n'; }
        else if (c == '\t') { res[j++] = '\\'; res[j++] = 't'; }
        else if (c != '\r') res[j++] = c;
    }
    j += sprintf(res + j, "\",\"output_b64\":\"");
    for (size_t i = 0; i < outlen; i += 3) {
        unsigned v = out[i] << 16;
        if (i + 1 < outlen) v |= out[i + 1] << 8;
        if (i + 2 < outlen) v |= out[i + 2];
        res[j++] = B64[v >> 18];
        res[j++] = B64[(v >> 12) & 63];
        res[j++] = i + 1 < outlen ? B64[(v >> 6) & 63] : '=';
        res[j++] = i + 2 < outlen ? B64[v & 63] : '=';
    }
    j += sprintf(res + j, "\"}");
    reply(s, "200 OK", "application/json", res, j);
    free(res);
    free(out);
}

static void serve_static(SOCKET s, const char *path, const char *file, const char *type) {
    size_t len;
    unsigned char *data = read_file(file, &len);
    if (!data) { reply(s, "404 Not Found", "text/plain", path, strlen(path)); return; }
    reply(s, "200 OK", type, (char *)data, len);
    free(data);
}

static void handle(SOCKET s, char *req) {
    size_t got = 0, need = 0;
    char *body = NULL;
    while (got < MAX_REQ) {
        int k = recv(s, req + got, (int)(MAX_REQ - got), 0);
        if (k <= 0) return;
        req[got += k] = 0;
        if (!body && (body = strstr(req, "\r\n\r\n"))) {
            body += 4;
            char *cl = strstr(req, "Content-Length:");
            need = (body - req) + (cl && cl < body ? strtoul(cl + 15, NULL, 10) : 0);
            if (need > MAX_REQ) { error(s, "Fichier trop grand"); return; }
        }
        if (body && got >= need) break;
    }
    if (!body || got < need) return;

    char method[8] = "", path[128] = "";
    sscanf(req, "%7s %127s", method, path);
    if (!strcmp(method, "GET")) {
        if (!strcmp(path, "/api/status")) {
            char keys[256], out[320];
            keys_json(keys, sizeof keys);
            snprintf(out, sizeof out, "{\"ok\":true,\"keys\":%s}", keys);
            json(s, out);
        } else if (!strcmp(path, "/")) serve_static(s, path, "ui/index.html", "text/html");
        else if (!strcmp(path, "/app.js")) serve_static(s, path, "ui/app.js", "text/javascript");
        else if (!strcmp(path, "/styles.css")) serve_static(s, path, "ui/styles.css", "text/css");
        else reply(s, "404 Not Found", "text/plain", "404", 3);
        return;
    }
    /* refuse les requetes envoyees par d'autres sites web */
    char *type = strstr(req, "Content-Type: application/json");
    if (strcmp(method, "POST") || !type || type > body) { error(s, "Requete refusee"); return; }
    if (!strcmp(path, "/api/keys/generate")) generate(s);
    else if (!strcmp(path, "/api/encrypt")) crypt_file(s, body, 1);
    else if (!strcmp(path, "/api/decrypt")) crypt_file(s, body, 0);
    else error(s, "Route inconnue");
}

int main(void) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 1;
    DWORD timeout = 1000;
#else
    struct timeval timeout = {1, 0};
#endif
    srand((unsigned)time(NULL));
    SOCKET server = socket(AF_INET, SOCK_STREAM, 0);
#ifndef _WIN32
    int yes = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
#endif
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    char *req = malloc(MAX_REQ + 1);
    if (!req || bind(server, (struct sockaddr *)&addr, sizeof addr) || listen(server, 16)) {
        printf("Erreur : impossible de demarrer (port %d deja utilise ?)\n", PORT);
        return 1;
    }
    printf("Serveur lance : http://127.0.0.1:%d  (Ctrl+C pour arreter)\n", PORT);
    fflush(stdout);
#ifdef _WIN32
    system("start http://127.0.0.1:8765");
#endif
    for (;;) {
        SOCKET c = accept(server, NULL, NULL);
#ifdef _WIN32
        if (c == INVALID_SOCKET) continue;
#else
        if (c < 0) continue;
#endif
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout);
        handle(c, req);
        closesocket(c);
        fflush(stdout);
    }
}
