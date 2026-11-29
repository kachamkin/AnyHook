/*
 * islands.c - count islands on a map typed in by the user.
 *
 * Map format: one row per line, cells are '0' (land) or '1' (water).
 * Spaces/tabs between cells are allowed ("0 1 1" and "011" both work).
 * Rows may have different lengths; missing cells are treated as water.
 * Land cells connect only North, South, West and East (no diagonals).
 * An empty line (or end of input) finishes the map.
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
        fprintf(stderr, "Error: out of memory.\n");
        exit(EXIT_FAILURE);
    }
    return q;
}

static void print_instructions(void)
{
    printf("=== Island Counter ===\n"
           "\n"
           "Type the map one row per line:\n"
           "  0 = land\n"
           "  1 = water\n"
           "Cells may be separated by spaces (\"0 1 1\") or not (\"011\").\n"
           "Land cells belong to the same island only if they touch\n"
           "North, South, West or East - diagonal contact does not count.\n"
           "Press Enter on an empty line when the map is complete.\n"
           "\n"
           "Example:\n"
           "  0 0 1 1 1\n"
           "  0 1 1 0 1\n"
           "  1 1 0 0 1\n"
           "  0 1 1 1 1\n"
           "  1 0 1 0 0\n"
           "  (this map has 5 islands)\n"
           "\n"
           "Enter your map:\n");
    fflush(stdout);
}

/* Reads one line of any length from stdin; returns NULL at EOF. Caller frees. */
static char *read_line(void)
{
    size_t cap = 128, len = 0;
    char *buf = xrealloc(NULL, cap);
    int c;

    while ((c = getchar()) != EOF && c != '\n') {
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

/*
 * Reads the map from stdin until an empty line or end of input.
 * A row with an invalid character is rejected and the user is asked
 * to type it again. Rows already entered are kept.
 */
static void read_map(Map *map)
{
    char  **rows = NULL;
    size_t *lens = NULL;
    size_t  nrows = 0, cap = 0, maxcols = 0;
    char   *line;

    while ((line = read_line()) != NULL) {
        size_t n = 0;
        int    blank = 1, bad = 0;

        for (size_t i = 0; line[i]; i++) {
            char ch = line[i];
            if (ch == LAND || ch == WATER) {
                line[n++] = ch;              /* compact in place */
                blank = 0;
            } else if (ch != ' ' && ch != '\t' && ch != '\r') {
                printf("Invalid character '%c' - use only 0 and 1. "
                       "Please re-enter row %zu:\n", ch, nrows + 1);
                fflush(stdout);
                bad = 1;
                break;
            }
        }
        if (bad) {
            free(line);
            continue;
        }
        if (blank) {                         /* empty line ends the map */
            free(line);
            break;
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

    map->rows  = nrows;
    map->cols  = maxcols;
    map->cells = xrealloc(NULL, nrows * maxcols);
    memset(map->cells, WATER, nrows * maxcols);       /* pad short rows */
    for (size_t r = 0; r < nrows; r++) {
        memcpy(map->cells + r * maxcols, rows[r], lens[r]);
        free(rows[r]);
    }
    free(rows);
    free(lens);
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

int main(void)
{
    Map map = {0};

    print_instructions();
    read_map(&map);

    if (map.rows == 0) {
        printf("The map is empty - there are no islands.\n");
    } else {
        size_t rows = map.rows, cols = map.cols;
        size_t n = count_islands(&map);
        printf("Map size: %zu x %zu\n", rows, cols);
        printf("Number of islands: %zu\n", n);
    }

    free(map.cells);
    return EXIT_SUCCESS;
}
