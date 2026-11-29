/*
 * islands.c - count islands on a map.
 *
 * Map format: one row per line, cells are '0' (land) or '1' (water).
 * Spaces/tabs between cells are allowed ("0 1 1" and "011" both work).
 * Rows may have different lengths; missing cells are treated as water.
 * Land cells connect only North, South, West and East (no diagonals).
 *
 * Usage:
 *   islands map.txt        read the map from a file
 *   islands < map.txt      read the map from standard input
 *
 * Build:
 *   cc -std=c99 -Wall -Wextra -O2 -o islands islands.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAND  '0'
#define WATER '1'

typedef struct {
    char  *cells;   /* rows * cols bytes, row-major */
    size_t rows;
    size_t cols;
} Map;

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q) {
        fprintf(stderr, "error: out of memory\n");
        exit(EXIT_FAILURE);
    }
    return q;
}

/* Reads one line of any length; returns NULL at EOF. Caller frees. */
static char *read_line(FILE *in)
{
    size_t cap = 128, len = 0;
    char *buf = xrealloc(NULL, cap);
    int c;

    while ((c = fgetc(in)) != EOF && c != '\n') {
        if (len + 1 >= cap) {
            cap *= 2;
            buf = xrealloc(buf, cap);
        }
        buf[len++] = (char)c;
    }
    if (c == EOF && len == 0) {
        free(buf);
        return NULL;
    }
    buf[len] = '\0';
    return buf;
}

/* Parses the map. Returns 0 on success, -1 on invalid input. */
static int read_map(FILE *in, Map *map)
{
    char  **rows = NULL;
    size_t *lens = NULL;
    size_t  nrows = 0, cap = 0, maxcols = 0;
    char   *line;
    int     ok = 1;

    while (ok && (line = read_line(in)) != NULL) {
        size_t n = 0;
        for (size_t i = 0; line[i]; i++) {
            char ch = line[i];
            if (ch == LAND || ch == WATER) {
                line[n++] = ch;              /* compact in place */
            } else if (ch != ' ' && ch != '\t' && ch != '\r') {
                fprintf(stderr, "error: invalid character '%c' on line %zu\n",
                        ch, nrows + 1);
                ok = 0;
                break;
            }
        }
        if (!ok) {
            free(line);
            break;
        }
        if (n == 0) {                        /* skip blank lines */
            free(line);
            continue;
        }
        if (nrows == cap) {
            cap = cap ? cap * 2 : 16;
            rows = xrealloc(rows, cap * sizeof *rows);
            lens = xrealloc(lens, cap * sizeof *lens);
        }
        rows[nrows] = line;
        lens[nrows] = n;
        if (n > maxcols)
            maxcols = n;
        nrows++;
    }

    if (ok) {
        map->rows  = nrows;
        map->cols  = maxcols;
        map->cells = xrealloc(NULL, nrows * maxcols);
        memset(map->cells, WATER, nrows * maxcols);   /* pad short rows */
        for (size_t r = 0; r < nrows; r++)
            memcpy(map->cells + r * maxcols, rows[r], lens[r]);
    }

    for (size_t r = 0; r < nrows; r++)
        free(rows[r]);
    free(rows);
    free(lens);
    return ok ? 0 : -1;
}

/*
 * Counts islands. Every land cell found starts a new island; its whole
 * island is then "sunk" (turned into water) with an iterative flood fill,
 * so the map is modified. An explicit stack is used instead of recursion
 * so large islands cannot overflow the call stack.
 */
static size_t count_islands(Map *map)
{
    const size_t rows = map->rows, cols = map->cols;
    char *g = map->cells;
    size_t count = 0;

    if (rows == 0 || cols == 0)
        return 0;

    /* Each cell is pushed at most once, so rows*cols entries suffice. */
    size_t *stack = xrealloc(NULL, rows * cols * sizeof *stack);

    for (size_t start = 0; start < rows * cols; start++) {
        if (g[start] != LAND)
            continue;

        count++;
        size_t top = 0;
        stack[top++] = start;
        g[start] = WATER;

        while (top > 0) {
            size_t idx = stack[--top];
            size_t r = idx / cols, c = idx % cols;

            if (r > 0        && g[idx - cols] == LAND) { g[idx - cols] = WATER; stack[top++] = idx - cols; } /* N */
            if (r + 1 < rows && g[idx + cols] == LAND) { g[idx + cols] = WATER; stack[top++] = idx + cols; } /* S */
            if (c > 0        && g[idx - 1]    == LAND) { g[idx - 1]    = WATER; stack[top++] = idx - 1;    } /* W */
            if (c + 1 < cols && g[idx + 1]    == LAND) { g[idx + 1]    = WATER; stack[top++] = idx + 1;    } /* E */
        }
    }

    free(stack);
    return count;
}

int main(int argc, char **argv)
{
    FILE *in = stdin;
    Map map = {0};

    if (argc > 2) {
        fprintf(stderr, "usage: %s [map-file]\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (argc == 2 && strcmp(argv[1], "-") != 0) {
        in = fopen(argv[1], "r");
        if (!in) {
            perror(argv[1]);
            return EXIT_FAILURE;
        }
    }

    int rc = read_map(in, &map);
    if (in != stdin)
        fclose(in);
    if (rc != 0)
        return EXIT_FAILURE;

    printf("%zu\n", count_islands(&map));
    free(map.cells);
    return EXIT_SUCCESS;
}
