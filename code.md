   

#define __USE_MINGW_ANSI_STDIO 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>

typedef unsigned long long u64;
typedef struct { char path[512]; u64 hash; } Entry;

#define MAXLVL 32
typedef struct {
    u64 *lvl[MAXLVL];
    int size[MAXLVL];
    int levels;
} Merkle;

static u64 fnv1a(const unsigned char *d, size_t len, u64 h) {
    size_t i;
    for (i = 0; i < len; i++) { h ^= d[i]; h *= 0x100000001b3ULL; }
    return h;
}

static u64 mix(u64 h) {
    h ^= h >> 33; h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33; h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33; return h;
}

static int hash_file(const char *path, u64 *out) {
    FILE *f = fopen(path, "rb");
    unsigned char buf[4096];
    size_t r;
    u64 h = 0xcbf29ce484222325ULL;
    if (!f) return 0;
    while ((r = fread(buf, 1, sizeof buf, f)) > 0) h = fnv1a(buf, r, h);
    fclose(f);
    *out = mix(h);
    return 1;
}

static u64 combine(u64 a, u64 b) {
    unsigned char t[16];
    memcpy(t, &a, 8);
    memcpy(t + 8, &b, 8);
    return mix(fnv1a(t, 16, 0xcbf29ce484222325ULL));
}

static Entry *list = NULL;
static int n = 0, cap = 0;

static void add_entry(const char *path, u64 h) {
    if (n == cap) {
        cap = cap ? cap * 2 : 64;
        list = realloc(list, cap * sizeof(Entry));
        if (!list) { printf("Out of memory\n"); exit(1); }
    }
    strncpy(list[n].path, path, 511);
    list[n].path[511] = 0;
    list[n].hash = h;
    n++;
}

static void scan(const char *dir) {
    DIR *d = opendir(dir);
    struct dirent *e;
    struct stat st;
    char p[512];
    u64 h;
    if (!d) { printf("Cannot open %s\n", dir); return; }
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
        if (stat(p, &st) != 0) continue;
        if (st.st_mode & S_IFDIR) scan(p);
        else if (st.st_mode & S_IFREG) {
            if (hash_file(p, &h)) add_entry(p, h);
        }
    }
    closedir(d);
}

static int cmp_entry(const void *a, const void *b) {
    return strcmp(((const Entry *)a)->path, ((const Entry *)b)->path);
}

static void build(Merkle *m, Entry *e, int cnt) {
    int i, L, s, ns;
    m->levels = 0;
    if (cnt == 0) return;
    m->lvl[0] = malloc(cnt * sizeof(u64));
    m->size[0] = cnt;
    for (i = 0; i < cnt; i++) m->lvl[0][i] = e[i].hash;
    m->levels = 1;
    while (m->size[m->levels - 1] > 1) {
        L = m->levels - 1;
        s = m->size[L];
        ns = (s + 1) / 2;
        m->lvl[L + 1] = malloc(ns * sizeof(u64));
        m->size[L + 1] = ns;
        for (i = 0; i < ns; i++) {
            u64 left = m->lvl[L][2 * i];
            u64 right = (2 * i + 1 < s) ? m->lvl[L][2 * i + 1] : left;
            m->lvl[L + 1][i] = combine(left, right);
        }
        m->levels++;
    }
}

static u64 root(Merkle *m) {
    return m->levels ? m->lvl[m->levels - 1][0] : 0;
}

static void freem(Merkle *m) {
    int i;
    for (i = 0; i < m->levels; i++) free(m->lvl[i]);
}

static int found = 0;

static void locate(Merkle *a, Merkle *b, int L, int i, Entry *e) {
    if (a->lvl[L][i] == b->lvl[L][i]) return;
    if (L == 0) {
        printf(" [MODIFIED] %s\n", e[i].path);
        found++;
        return;
    }
    locate(a, b, L - 1, 2 * i, e);
    if (2 * i + 1 < a->size[L - 1]) locate(a, b, L - 1, 2 * i + 1, e);
}

static void save_baseline(const char *f) {
    int i;
    FILE *o = fopen(f, "w");
    if (!o) { printf("Cannot write baseline file\n"); exit(1); }
    for (i = 0; i < n; i++) fprintf(o, "%016llx %s\n", list[i].hash, list[i].path);
    fclose(o);
}

static Entry *load_baseline(const char *f, int *cnt) {
    FILE *in = fopen(f, "r");
    Entry *b = NULL;
    int c = 0, bc = 0;
    unsigned long long h;
    char p[512];
    if (!in) { printf("Cannot open baseline file\n"); exit(1); }
    while (fscanf(in, "%llx %511[^\n]\n", &h, p) == 2) {
        if (c == bc) {
            bc = bc ? bc * 2 : 64;
            b = realloc(b, bc * sizeof(Entry));
        }
        strcpy(b[c].path, p);
        b[c].hash = h;
        c++;
    }
    fclose(in);
    *cnt = c;
    return b;
}

static int run(void) {
    Merkle cur, old;
    Entry *base;
    int bn, same, i, j, c, choice;
    char dir[400], bfile[400];

    while (1) {
        printf("\n=== File Integrity Checker ===\n");
        printf("1. Init (create baseline)\n");
        printf("2. Check (detect tampering)\n");
        printf("3. Exit\n");
        printf("Enter choice: ");
        if (scanf("%d", &choice) != 1) return 1;

        if (choice == 3) {
            printf("Exiting...\n");
            return 0;
        }
        if (choice != 1 && choice != 2) {
            printf("Invalid choice. Please try again.\n");
            continue;
        }

        /* Reset state for each menu action */
        n = 0;
        found = 0;

        printf("Enter directory: ");
        scanf(" %399[^\n]", dir);
        printf("Enter baseline file name: ");
        scanf(" %399[^\n]", bfile);

        scan(dir);
        qsort(list, n, sizeof(Entry), cmp_entry);
        build(&cur, list, n);

        if (choice == 1) {
            save_baseline(bfile);
            printf("Baseline saved: %d files, Merkle root = %016llx\n", n, root(&cur));
            freem(&cur);
            continue;
        }

        base = load_baseline(bfile, &bn);
        build(&old, base, bn);
        printf("Baseline root: %016llx\nCurrent root: %016llx\n", root(&old), root(&cur));

        if (root(&old) == root(&cur)) {
            printf("RESULT: All %d files intact.\n", n);
            freem(&cur);
            freem(&old);
            free(base);
            continue;
        }

        printf("ALERT: Unauthorized changes detected!\n");
        same = (n == bn);
        for (i = 0; same && i < n; i++)
            if (strcmp(list[i].path, base[i].path)) same = 0;

        if (same) {
            locate(&old, &cur, old.levels - 1, 0, list);
        } else {
            i = 0;
            j = 0;
            while (i < bn || j < n) {
                c = (i >= bn) ? 1 : (j >= n) ? -1 : strcmp(base[i].path, list[j].path);
                if (c < 0) {
                    printf(" [DELETED] %s\n", base[i++].path);
                    found++;
                } else if (c > 0) {
                    printf(" [NEW] %s\n", list[j++].path);
                    found++;
                } else {
                    if (base[i].hash != list[j].hash) {
                        printf(" [MODIFIED] %s\n", list[j].path);
                        found++;
                    }
                    i++;
                    j++;
                }
            }
        }
        printf("Total issues: %d\n", found);
        freem(&cur);
        freem(&old);
        free(base);
    }
}

int main(void) {
    int r = run();
    free(list);
    printf("\nPress Enter to exit...");
    getchar();
    getchar();
    return r;
}