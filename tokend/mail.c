// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Mails through the local MTA (sendmail -t -i), from templates in MailTemplates:
//
//   <MailTemplates>/<lang>/<name>.txt   mails to the users, lang de or en
//   <MailTemplates>/admin/<name>.txt    mails to AdminMail
//
// A template starts with "Subject: ..." and an empty line, then the text (UTF-8). {{key}} is replaced by a value;
// values from the users only go into the text, line breaks are removed from the subject.

#include <sys/wait.h>

#define MAIL_MAX_TEMPLATE   (64 * 1024)

static const char *const mail_langs[] = {"de", "en"};

// Names of the templates per language, and of the admin templates; all must exist at the start
static const char *const mail_user_templates[] = {"confirm", "approved", "rejected", "revoked", "quota", "reminder"};
static const char *const mail_admin_templates[] = {"pending", "quota"};

// A template: the subject and the text
typedef struct {
    const char *subject;
    const char *body;
} mail_template_t;

static apr_hash_t *mail_templates = NULL; // "<lang>/<name>" or "admin/<name>" -> mail_template_t

static const char *mailLoadOne(apr_pool_t *p, const char *dir, const char *name) {
    const char *path = apr_pstrcat(p, tokend_cfg.templates, "/", dir, "/", name, ".txt", NULL);
    FILE *f = fopen(path, "r");
    if (f == NULL) {
        return apr_psprintf(p, "mail template %s: %s", path, strerror(errno));
    }
    char *data = apr_palloc(p, MAIL_MAX_TEMPLATE + 1);
    const size_t n = fread(data, 1, MAIL_MAX_TEMPLATE + 1, f);
    fclose(f);
    if (n > MAIL_MAX_TEMPLATE) {
        return apr_psprintf(p, "mail template %s: larger than %d bytes", path, MAIL_MAX_TEMPLATE);
    }
    data[n] = '\0';
    char *nl = strchr(data, '\n');
    if (strncmp(data, "Subject:", 8) != 0 || nl == NULL || (nl[1] != '\n' && strncmp(nl + 1, "\r\n", 2) != 0)) {
        return apr_psprintf(p, "mail template %s: expected \"Subject: ...\" and an empty line", path);
    }
    *nl = '\0';
    if (nl > data && nl[-1] == '\r') {
        nl[-1] = '\0';
    }
    mail_template_t *t = apr_palloc(p, sizeof(*t));
    t->subject = apr_pstrdup(p, data + 8 + strspn(data + 8, " \t"));
    t->body = nl + (nl[1] == '\n' ? 2 : 3);
    apr_hash_set(mail_templates, apr_pstrcat(p, dir, "/", name, NULL), APR_HASH_KEY_STRING, t);
    return NULL;
}

// Reads all templates. Returns NULL or an error message.
static const char *mailLoadTemplates(apr_pool_t *p) {
    mail_templates = apr_hash_make(p);
    const char *err = NULL;
    for (size_t l = 0; l < sizeof(mail_langs) / sizeof(mail_langs[0]) && err == NULL; ++l) {
        for (size_t i = 0; i < sizeof(mail_user_templates) / sizeof(mail_user_templates[0]) && err == NULL; ++i) {
            err = mailLoadOne(p, mail_langs[l], mail_user_templates[i]);
        }
    }
    for (size_t i = 0; i < sizeof(mail_admin_templates) / sizeof(mail_admin_templates[0]) && err == NULL; ++i) {
        err = mailLoadOne(p, "admin", mail_admin_templates[i]);
    }
    return err;
}

// Replaces {{key}} in text by the values of vars (key, value, key, value, ..., NULL); unknown keys stay. With oneLine,
// line breaks in the values become spaces.
static const char *mailFill(apr_pool_t *p, const char *text, const char *const *vars, const int oneLine) {
    char *out = apr_pstrdup(p, "");
    const char *cur = text;
    const char *open;
    while ((open = strstr(cur, "{{")) != NULL) {
        const char *close = strstr(open + 2, "}}");
        if (close == NULL) {
            break;
        }
        const size_t keyLen = (size_t) (close - open - 2);
        const char *value = NULL;
        for (const char *const *v = vars; *v != NULL && v[1] != NULL; v += 2) {
            if (strlen(v[0]) == keyLen && strncmp(v[0], open + 2, keyLen) == 0) {
                value = v[1];
                break;
            }
        }
        out = apr_pstrcat(p, out, apr_pstrmemdup(p, cur, (apr_size_t) (open - cur)), NULL);
        if (value == NULL) {
            out = apr_pstrcat(p, out, apr_pstrmemdup(p, open, (apr_size_t) (close + 2 - open)), NULL);
        } else if (oneLine) {
            char *v = apr_pstrdup(p, value);
            for (char *c = v; *c != '\0'; ++c) {
                if (*c == '\r' || *c == '\n') {
                    *c = ' ';
                }
            }
            out = apr_pstrcat(p, out, v, NULL);
        } else {
            out = apr_pstrcat(p, out, value, NULL);
        }
        cur = close + 2;
    }
    return apr_pstrcat(p, out, cur, NULL);
}

// Standard base64 (RFC 4648 section 4) of len bytes
static char *mailBase64(apr_pool_t *p, const unsigned char *in, const size_t len) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char *out = apr_palloc(p, (len + 2) / 3 * 4 + 1);
    char *o = out;
    for (size_t i = 0; i < len; i += 3) {
        const unsigned v = (unsigned) in[i] << 16 | (i + 1 < len ? (unsigned) in[i + 1] << 8 : 0)
                           | (i + 2 < len ? in[i + 2] : 0);
        *o++ = alphabet[v >> 18 & 0x3f];
        *o++ = alphabet[v >> 12 & 0x3f];
        *o++ = i + 1 < len ? alphabet[v >> 6 & 0x3f] : '=';
        *o++ = i + 2 < len ? alphabet[v & 0x3f] : '=';
    }
    *o = '\0';
    return out;
}

// A header value as RFC 2047 encoded words if it is not plain ASCII: at most 45 bytes per word (75 characters
// encoded), split between UTF-8 characters, the words on folded lines
static const char *mailHeaderValue(apr_pool_t *p, const char *value) {
    const unsigned char *in = (const unsigned char *) value;
    const size_t len = strlen(value);
    int ascii = 1;
    for (size_t i = 0; i < len && ascii; ++i) {
        ascii = in[i] < 0x80;
    }
    if (ascii) {
        return value;
    }
    const char *out = "";
    size_t start = 0;
    while (start < len) {
        size_t end = start + 45 < len ? start + 45 : len;
        while (end < len && end > start && (in[end] & 0xc0) == 0x80) {
            --end; // don't split a character
        }
        out = apr_pstrcat(p, out, start > 0 ? "\n " : "", "=?UTF-8?B?", mailBase64(p, in + start, end - start), "?=",
                          NULL);
        start = end;
    }
    return out;
}

// Sends the template "<dir>/<name>" to to, with vars as in mailFill. Returns 0 or -1 (logged).
static int mailSend(apr_pool_t *p, const char *to, const char *dir, const char *name, const char *const *vars) {
    const mail_template_t *t = apr_hash_get(mail_templates, apr_pstrcat(p, dir, "/", name, NULL), APR_HASH_KEY_STRING);
    if (t == NULL || !validEmail(to)) {
        logMsg(LOG_ERR, "mail %s/%s to %s: no template or invalid address", dir, name, to);
        return -1;
    }
    const char *msg = apr_pstrcat(p,
                                  "From: ", tokend_cfg.mailFrom, "\n",
                                  "To: ", to, "\n",
                                  "Subject: ", mailHeaderValue(p, mailFill(p, t->subject, vars, 1)), "\n",
                                  "MIME-Version: 1.0\n",
                                  "Content-Type: text/plain; charset=UTF-8\n",
                                  "Content-Transfer-Encoding: 8bit\n",
                                  "Auto-Submitted: auto-generated\n",
                                  "\n", mailFill(p, t->body, vars, 0), NULL);

    int fds[2];
    if (pipe(fds) != 0) {
        logMsg(LOG_ERR, "mail to %s: pipe: %s", to, strerror(errno));
        return -1;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        logMsg(LOG_ERR, "mail to %s: fork: %s", to, strerror(errno));
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(fds[0], STDIN_FILENO);
        close(fds[0]);
        close(fds[1]);
        execl(tokend_cfg.sendmail, tokend_cfg.sendmail, "-t", "-i", (char *) NULL);
        _exit(127);
    }
    close(fds[0]);
    const size_t len = strlen(msg);
    size_t written = 0;
    while (written < len) {
        const ssize_t n = write(fds[1], msg + written, len - written);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        written += (size_t) n;
    }
    close(fds[1]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (written < len || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        logMsg(LOG_ERR, "mail %s/%s to %s: %s failed (exit %d)", dir, name, to, tokend_cfg.sendmail,
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return -1;
    }
    logMsg(LOG_INFO, "mail %s/%s sent to %s", dir, name, to);
    return 0;
}
