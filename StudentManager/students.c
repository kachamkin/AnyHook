/*
 * students.c - interactive manager for a collection of student records.
 *
 * Every student has four data fields (name, age, group number, average
 * grade) plus an internal ID that the program assigns automatically.
 * IDs grow by one for every added student, so they also record the order
 * of addition ("date of addition") and make deleting/modifying by ID easy.
 *
 * The collection is a dynamically growing array (malloc/realloc/free).
 *
 * File format (plain text, one student per line, ';' separated):
 *     name;age;group;average
 * e.g.
 *     Ivan Petrov;19;101;4.50
 *
 * Build:  gcc -std=c99 -Wall -Wextra -O2 -o students students.c
 */

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_LEN   64
#define LINE_LEN   256
#define MIN_AGE    1
#define MAX_AGE    150
#define MIN_GRADE  0.0
#define MAX_GRADE  10.0

/* ------------------------------------------------------------------ */
/* Data types                                                          */
/* ------------------------------------------------------------------ */

typedef struct {
    int    id;               /* internal, unique, increasing */
    char   name[NAME_LEN];
    int    age;
    int    group;
    double average;
} Student;

typedef struct {
    Student *items;
    size_t   count;
    size_t   capacity;
    int      next_id;
} StudentList;

/* ------------------------------------------------------------------ */
/* Dynamic list management                                             */
/* ------------------------------------------------------------------ */

static void list_init(StudentList *list)
{
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
    list->next_id = 1;
}

static void list_free(StudentList *list)
{
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

/* Makes sure there is room for at least one more element. */
static int list_reserve_one(StudentList *list)
{
    if (list->count < list->capacity)
        return 1;

    size_t new_cap = list->capacity ? list->capacity * 2 : 4;
    Student *tmp = realloc(list->items, new_cap * sizeof *tmp);
    if (!tmp) {
        fprintf(stderr, "Error: out of memory.\n");
        return 0;
    }
    list->items = tmp;
    list->capacity = new_cap;
    return 1;
}

/* Appends a copy of *s, assigning it a fresh ID. Returns the ID or 0. */
static int list_add(StudentList *list, const Student *s)
{
    if (!list_reserve_one(list))
        return 0;
    Student *dst = &list->items[list->count++];
    *dst = *s;
    dst->id = list->next_id++;
    return dst->id;
}

static void list_remove_at(StudentList *list, size_t index)
{
    if (index >= list->count)
        return;
    memmove(&list->items[index], &list->items[index + 1],
            (list->count - index - 1) * sizeof(Student));
    list->count--;

    /* Give memory back when the array becomes mostly empty. */
    if (list->capacity > 4 && list->count < list->capacity / 4) {
        size_t new_cap = list->capacity / 2;
        Student *tmp = realloc(list->items, new_cap * sizeof *tmp);
        if (tmp) {
            list->items = tmp;
            list->capacity = new_cap;
        }
    }
}

/* Returns the index of the student with the given ID, or -1. */
static long list_find_id(const StudentList *list, int id)
{
    for (size_t i = 0; i < list->count; i++)
        if (list->items[i].id == id)
            return (long)i;
    return -1;
}

/* ------------------------------------------------------------------ */
/* Validation helpers                                                  */
/* ------------------------------------------------------------------ */

static int valid_name(const char *name)
{
    if (!name[0] || strlen(name) >= NAME_LEN)
        return 0;
    /* ';' is the file field separator, so it may not appear in a name. */
    if (strchr(name, ';'))
        return 0;
    for (const char *p = name; *p; p++)
        if (!isspace((unsigned char)*p))
            return 1;
    return 0;                      /* only whitespace */
}

static int valid_age(int age)        { return age >= MIN_AGE && age <= MAX_AGE; }
static int valid_group(int group)    { return group > 0; }
static int valid_grade(double grade) { return grade >= MIN_GRADE && grade <= MAX_GRADE; }

static int valid_student(const Student *s)
{
    return valid_name(s->name) && valid_age(s->age) &&
           valid_group(s->group) && valid_grade(s->average);
}

/* Removes leading/trailing whitespace (incl. '\n', '\r') in place. */
static char *trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

static int parse_int(const char *text, int *out)
{
    char *end;
    errno = 0;
    long v = strtol(text, &end, 10);
    if (end == text || errno == ERANGE || v < INT_MIN || v > INT_MAX)
        return 0;
    while (isspace((unsigned char)*end))
        end++;
    if (*end)
        return 0;
    *out = (int)v;
    return 1;
}

static int parse_double(const char *text, double *out)
{
    char buf[LINE_LEN];
    char *end;

    /* Accept "4,5" as well as "4.5". */
    strncpy(buf, text, sizeof buf - 1);
    buf[sizeof buf - 1] = '\0';
    char *comma = strchr(buf, ',');
    if (comma && !strchr(buf, '.'))
        *comma = '.';

    errno = 0;
    double v = strtod(buf, &end);
    if (end == buf || errno == ERANGE)
        return 0;
    while (isspace((unsigned char)*end))
        end++;
    if (*end)
        return 0;
    *out = v;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Keyboard input helpers                                              */
/* ------------------------------------------------------------------ */

/*
 * Reads one line from stdin into buf (without the newline).
 * Discards the rest of an over-long line. Returns 0 on EOF.
 */
static int read_line(const char *prompt, char *buf, size_t size)
{
    if (prompt)
        printf("%s", prompt);
    fflush(stdout);

    if (!fgets(buf, (int)size, stdin)) {
        buf[0] = '\0';
        return 0;
    }
    char *nl = strchr(buf, '\n');
    if (nl) {
        *nl = '\0';
    } else {
        int c;
        while ((c = getchar()) != '\n' && c != EOF)
            ;
    }
    /* Strip trailing '\r' (Windows line endings). */
    size_t len = strlen(buf);
    if (len && buf[len - 1] == '\r')
        buf[len - 1] = '\0';
    return 1;
}

/* Exits cleanly if stdin is closed, so the program never loops forever. */
static void require_input(int ok)
{
    if (!ok) {
        printf("\nEnd of input. Exiting.\n");
        exit(EXIT_SUCCESS);
    }
}

static int input_int(const char *prompt, int min, int max)
{
    char buf[LINE_LEN];
    int v;
    for (;;) {
        require_input(read_line(prompt, buf, sizeof buf));
        if (parse_int(trim(buf), &v) && v >= min && v <= max)
            return v;
        printf("  Please enter a whole number from %d to %d.\n", min, max);
    }
}

static double input_double(const char *prompt, double min, double max)
{
    char buf[LINE_LEN];
    double v;
    for (;;) {
        require_input(read_line(prompt, buf, sizeof buf));
        if (parse_double(trim(buf), &v) && v >= min && v <= max)
            return v;
        printf("  Please enter a number from %.2f to %.2f.\n", min, max);
    }
}

static void input_name(const char *prompt, char *out)
{
    char buf[LINE_LEN];
    for (;;) {
        require_input(read_line(prompt, buf, sizeof buf));
        char *t = trim(buf);
        if (valid_name(t)) {
            strcpy(out, t);
            return;
        }
        printf("  Name must be 1-%d characters, not blank, without ';'.\n",
               NAME_LEN - 1);
    }
}

static int input_yes_no(const char *prompt)
{
    char buf[LINE_LEN];
    for (;;) {
        require_input(read_line(prompt, buf, sizeof buf));
        char c = (char)tolower((unsigned char)*trim(buf));
        if (c == 'y') return 1;
        if (c == 'n') return 0;
        printf("  Please answer y or n.\n");
    }
}

static void input_filename(const char *prompt, char *out, size_t size)
{
    char buf[LINE_LEN];
    for (;;) {
        require_input(read_line(prompt, buf, sizeof buf));
        char *t = trim(buf);
        if (*t && strlen(t) < size) {
            strcpy(out, t);
            return;
        }
        printf("  File name cannot be empty.\n");
    }
}

/* Reads all fields of a student from the keyboard. */
static void input_student(Student *s)
{
    memset(s, 0, sizeof *s);
    input_name  ("  Name          : ", s->name);
    s->age     = input_int   ("  Age           : ", MIN_AGE, MAX_AGE);
    s->group   = input_int   ("  Group number  : ", 1, INT_MAX);
    s->average = input_double("  Average grade : ", MIN_GRADE, MAX_GRADE);
}

/* ------------------------------------------------------------------ */
/* Display                                                             */
/* ------------------------------------------------------------------ */

static void print_header(void)
{
    printf("+------+------+----------------------------------+-----+--------+---------+\n");
    printf("|  #   |  ID  | Name                             | Age | Group  | Average |\n");
    printf("+------+------+----------------------------------+-----+--------+---------+\n");
}

static void print_footer(void)
{
    printf("+------+------+----------------------------------+-----+--------+---------+\n");
}

static void print_row(size_t index, const Student *s)
{
    printf("| %4zu | %4d | %-32.32s | %3d | %6d | %7.2f |\n",
           index + 1, s->id, s->name, s->age, s->group, s->average);
}

static void display_all(const StudentList *list)
{
    if (list->count == 0) {
        printf("The list is empty.\n");
        return;
    }
    print_header();
    for (size_t i = 0; i < list->count; i++)
        print_row(i, &list->items[i]);
    print_footer();
    printf("Total: %zu student(s).\n", list->count);
}

/* ------------------------------------------------------------------ */
/* File I/O                                                            */
/* ------------------------------------------------------------------ */

/* Parses "name;age;group;average". Returns 1 on success. */
static int parse_student_line(char *line, Student *s)
{
    char *fields[4];
    char *p = line;

    for (int i = 0; i < 4; i++) {
        fields[i] = p;
        char *sep = strchr(p, ';');
        if (i < 3) {
            if (!sep)
                return 0;
            *sep = '\0';
            p = sep + 1;
        } else if (sep) {
            return 0;               /* too many fields */
        }
    }

    memset(s, 0, sizeof *s);
    char *name = trim(fields[0]);
    if (strlen(name) >= NAME_LEN)
        return 0;
    strcpy(s->name, name);

    if (!parse_int(trim(fields[1]), &s->age) ||
        !parse_int(trim(fields[2]), &s->group) ||
        !parse_double(trim(fields[3]), &s->average))
        return 0;

    return valid_student(s);
}

/* Appends students from a file. Returns number loaded, or -1 on error. */
static long load_from_file(StudentList *list, const char *filename)
{
    FILE *f = fopen(filename, "r");
    if (!f) {
        perror("Cannot open file");
        return -1;
    }

    char line[LINE_LEN];
    long loaded = 0, line_no = 0, skipped = 0;

    while (fgets(line, sizeof line, f)) {
        line_no++;

        if (!strchr(line, '\n') && !feof(f)) {
            /* Line too long: skip the rest of it. */
            int c;
            while ((c = fgetc(f)) != '\n' && c != EOF)
                ;
            printf("  Line %ld skipped: too long.\n", line_no);
            skipped++;
            continue;
        }

        char *t = trim(line);
        if (*t == '\0' || *t == '#')        /* blank line or comment */
            continue;

        Student s;
        if (!parse_student_line(t, &s)) {
            printf("  Line %ld skipped: invalid format or values.\n", line_no);
            skipped++;
            continue;
        }
        if (!list_add(list, &s))
            break;
        loaded++;
    }

    if (ferror(f))
        perror("Error while reading file");
    fclose(f);

    if (skipped)
        printf("  %ld line(s) skipped.\n", skipped);
    return loaded;
}

/* Writes students to a file. If indices is NULL, writes the whole list. */
static int save_to_file(const StudentList *list, const char *filename,
                        const size_t *indices, size_t n)
{
    FILE *f = fopen(filename, "w");
    if (!f) {
        perror("Cannot open file for writing");
        return 0;
    }

    fprintf(f, "# name;age;group;average\n");
    size_t total = indices ? n : list->count;
    for (size_t i = 0; i < total; i++) {
        const Student *s = &list->items[indices ? indices[i] : i];
        fprintf(f, "%s;%d;%d;%.2f\n", s->name, s->age, s->group, s->average);
    }

    int ok = !ferror(f);
    if (fclose(f) != 0)
        ok = 0;
    if (!ok)
        perror("Error while writing file");
    return ok;
}

/* ------------------------------------------------------------------ */
/* Sorting                                                             */
/* ------------------------------------------------------------------ */

typedef int (*CompareFn)(const Student *, const Student *);

static CompareFn sort_cmp;   /* used by qsort_adapter */
static int       sort_dir;   /* +1 ascending, -1 descending */

static int cmp_id(const Student *a, const Student *b)
{
    return (a->id > b->id) - (a->id < b->id);
}

static int cmp_name(const Student *a, const Student *b)
{
    /* Case-insensitive comparison. */
    const unsigned char *p = (const unsigned char *)a->name;
    const unsigned char *q = (const unsigned char *)b->name;
    while (*p && tolower(*p) == tolower(*q)) {
        p++;
        q++;
    }
    int r = tolower(*p) - tolower(*q);
    return r ? r : cmp_id(a, b);
}

static int cmp_age(const Student *a, const Student *b)
{
    int r = (a->age > b->age) - (a->age < b->age);
    return r ? r : cmp_name(a, b);
}

static int cmp_group(const Student *a, const Student *b)
{
    int r = (a->group > b->group) - (a->group < b->group);
    return r ? r : cmp_name(a, b);
}

static int cmp_average(const Student *a, const Student *b)
{
    int r = (a->average > b->average) - (a->average < b->average);
    return r ? r : cmp_name(a, b);
}

static int qsort_adapter(const void *a, const void *b)
{
    return sort_dir * sort_cmp((const Student *)a, (const Student *)b);
}

/* ------------------------------------------------------------------ */
/* Menu actions                                                        */
/* ------------------------------------------------------------------ */

static void action_read_keyboard(StudentList *list)
{
    int n = input_int("How many students do you want to enter? ", 1, 1000);
    for (int i = 0; i < n; i++) {
        Student s;
        printf("Student %d of %d:\n", i + 1, n);
        input_student(&s);
        int id = list_add(list, &s);
        if (!id)
            return;
        printf("  -> added with ID %d.\n", id);
    }
}

static void action_read_file(StudentList *list)
{
    char filename[LINE_LEN];
    input_filename("File name to read: ", filename, sizeof filename);

    if (list->count > 0 &&
        input_yes_no("Replace the current list (y) or append to it (n)? ")) {
        list_free(list);
        list_init(list);
    }

    long n = load_from_file(list, filename);
    if (n >= 0)
        printf("%ld student(s) loaded. The list now has %zu.\n", n, list->count);
}

static void action_write_file(const StudentList *list)
{
    if (list->count == 0) {
        printf("The list is empty, nothing to write.\n");
        return;
    }
    char filename[LINE_LEN];
    input_filename("File name to write: ", filename, sizeof filename);
    if (save_to_file(list, filename, NULL, 0))
        printf("%zu student(s) written to '%s'.\n", list->count, filename);
}

static void action_add(StudentList *list)
{
    Student s;
    printf("New student:\n");
    input_student(&s);
    int id = list_add(list, &s);
    if (id)
        printf("Student added with ID %d.\n", id);
}

/* Asks for an ID or a list position; returns the index, or -1. */
static long choose_student(const StudentList *list, const char *verb)
{
    if (list->count == 0) {
        printf("The list is empty.\n");
        return -1;
    }
    display_all(list);
    printf("Select the student to %s:\n", verb);
    printf("  1. By ID\n  2. By position (#)\n  0. Cancel\n");
    int how = input_int("Choice: ", 0, 2);

    if (how == 1) {
        int id = input_int("ID: ", 1, INT_MAX);
        long idx = list_find_id(list, id);
        if (idx < 0)
            printf("No student with ID %d.\n", id);
        return idx;
    }
    if (how == 2)
        return input_int("Position (#): ", 1, (int)list->count) - 1;
    return -1;
}

static void action_delete(StudentList *list)
{
    long idx = choose_student(list, "delete");
    if (idx < 0)
        return;

    const Student *s = &list->items[idx];
    printf("Delete '%s' (ID %d)? ", s->name, s->id);
    if (input_yes_no("[y/n]: ")) {
        list_remove_at(list, (size_t)idx);
        printf("Student deleted.\n");
    } else {
        printf("Cancelled.\n");
    }
}

/* Prompts for a new value; an empty line keeps the old one. */
static void edit_name(char *name)
{
    char buf[LINE_LEN];
    for (;;) {
        printf("  Name [%s]: ", name);
        require_input(read_line(NULL, buf, sizeof buf));
        char *t = trim(buf);
        if (!*t)
            return;
        if (valid_name(t)) {
            strcpy(name, t);
            return;
        }
        printf("  Name must be 1-%d characters, without ';'.\n", NAME_LEN - 1);
    }
}

static void edit_int(const char *label, int *value, int min, int max)
{
    char buf[LINE_LEN];
    int v;
    for (;;) {
        printf("  %s [%d]: ", label, *value);
        require_input(read_line(NULL, buf, sizeof buf));
        char *t = trim(buf);
        if (!*t)
            return;
        if (parse_int(t, &v) && v >= min && v <= max) {
            *value = v;
            return;
        }
        printf("  Please enter a whole number from %d to %d.\n", min, max);
    }
}

static void edit_double(const char *label, double *value, double min, double max)
{
    char buf[LINE_LEN];
    double v;
    for (;;) {
        printf("  %s [%.2f]: ", label, *value);
        require_input(read_line(NULL, buf, sizeof buf));
        char *t = trim(buf);
        if (!*t)
            return;
        if (parse_double(t, &v) && v >= min && v <= max) {
            *value = v;
            return;
        }
        printf("  Please enter a number from %.2f to %.2f.\n", min, max);
    }
}

static void action_modify(StudentList *list)
{
    long idx = choose_student(list, "modify");
    if (idx < 0)
        return;

    Student s = list->items[idx];       /* edit a copy, commit at the end */
    printf("Enter new values (press Enter to keep the current value):\n");
    edit_name(s.name);
    edit_int("Age", &s.age, MIN_AGE, MAX_AGE);
    edit_int("Group number", &s.group, 1, INT_MAX);
    edit_double("Average grade", &s.average, MIN_GRADE, MAX_GRADE);

    list->items[idx] = s;
    printf("Student ID %d updated:\n", s.id);
    print_header();
    print_row((size_t)idx, &s);
    print_footer();
}

static void action_sort(StudentList *list)
{
    if (list->count < 2) {
        printf("Nothing to sort.\n");
        return;
    }
    printf("Sort by:\n"
           "  1. Name\n"
           "  2. Age\n"
           "  3. Group number\n"
           "  4. Average grade\n"
           "  5. Date of addition (ID)\n"
           "  0. Cancel\n");
    int key = input_int("Choice: ", 0, 5);
    if (key == 0)
        return;

    static const CompareFn fns[] = { NULL, cmp_name, cmp_age, cmp_group,
                                     cmp_average, cmp_id };
    sort_cmp = fns[key];

    printf("Order:\n  1. Ascending\n  2. Descending\n");
    sort_dir = input_int("Choice: ", 1, 2) == 1 ? 1 : -1;

    qsort(list->items, list->count, sizeof(Student), qsort_adapter);
    printf("Sorted.\n");
    display_all(list);
}

/* Returns 1 if the haystack contains needle, ignoring case. */
static int contains_ci(const char *haystack, const char *needle)
{
    size_t n = strlen(needle);
    if (n == 0)
        return 1;
    for (; *haystack; haystack++) {
        size_t i = 0;
        while (i < n && haystack[i] &&
               tolower((unsigned char)haystack[i]) ==
               tolower((unsigned char)needle[i]))
            i++;
        if (i == n)
            return 1;
    }
    return 0;
}

static void action_filter(const StudentList *list)
{
    if (list->count == 0) {
        printf("The list is empty.\n");
        return;
    }

    printf("Filter by:\n"
           "  1. Name contains text\n"
           "  2. Age range\n"
           "  3. Group number\n"
           "  4. Average grade range\n"
           "  0. Cancel\n");
    int crit = input_int("Choice: ", 0, 4);
    if (crit == 0)
        return;

    char text[LINE_LEN] = "";
    int    imin = 0, imax = 0, group = 0;
    double dmin = 0, dmax = 0;

    switch (crit) {
    case 1:
        require_input(read_line("Text to search for: ", text, sizeof text));
        strcpy(text, trim(text));
        break;
    case 2:
        imin = input_int("Minimum age: ", MIN_AGE, MAX_AGE);
        imax = input_int("Maximum age: ", imin, MAX_AGE);
        break;
    case 3:
        group = input_int("Group number: ", 1, INT_MAX);
        break;
    case 4:
        dmin = input_double("Minimum average: ", MIN_GRADE, MAX_GRADE);
        dmax = input_double("Maximum average: ", dmin, MAX_GRADE);
        break;
    }

    /* Collect matching indices in a dynamically allocated array. */
    size_t *matches = malloc(list->count * sizeof *matches);
    if (!matches) {
        fprintf(stderr, "Error: out of memory.\n");
        return;
    }
    size_t n = 0;

    for (size_t i = 0; i < list->count; i++) {
        const Student *s = &list->items[i];
        int ok = 0;
        switch (crit) {
        case 1: ok = contains_ci(s->name, text);                    break;
        case 2: ok = s->age >= imin && s->age <= imax;              break;
        case 3: ok = s->group == group;                             break;
        case 4: ok = s->average >= dmin && s->average <= dmax;      break;
        }
        if (ok)
            matches[n++] = i;
    }

    if (n == 0) {
        printf("No students match the filter.\n");
    } else {
        print_header();
        for (size_t i = 0; i < n; i++)
            print_row(matches[i], &list->items[matches[i]]);
        print_footer();
        printf("%zu of %zu student(s) match.\n", n, list->count);

        if (input_yes_no("Save the filtered students to a file? [y/n]: ")) {
            char filename[LINE_LEN];
            input_filename("File name to write: ", filename, sizeof filename);
            if (save_to_file(list, filename, matches, n))
                printf("%zu student(s) written to '%s'.\n", n, filename);
        }
    }
    free(matches);
}

/* ------------------------------------------------------------------ */
/* Main menu                                                           */
/* ------------------------------------------------------------------ */

static void print_menu(void)
{
    printf("\n========== STUDENT MANAGER ==========\n"
           "  1. Read students from keyboard\n"
           "  2. Read students from file\n"
           "  3. Display all students\n"
           "  4. Write students to file\n"
           "  5. Sort students\n"
           "  6. Delete a student\n"
           "  7. Add a student\n"
           "  8. Modify a student\n"
           "  9. Filter students\n"
           "  0. Exit\n"
           "=====================================\n");
}

int main(void)
{
    StudentList list;
    list_init(&list);

    for (;;) {
        print_menu();
        int choice = input_int("Your choice: ", 0, 9);
        printf("\n");

        switch (choice) {
        case 1: action_read_keyboard(&list); break;
        case 2: action_read_file(&list);     break;
        case 3: display_all(&list);          break;
        case 4: action_write_file(&list);    break;
        case 5: action_sort(&list);          break;
        case 6: action_delete(&list);        break;
        case 7: action_add(&list);           break;
        case 8: action_modify(&list);        break;
        case 9: action_filter(&list);        break;
        case 0:
            list_free(&list);
            printf("Goodbye!\n");
            return EXIT_SUCCESS;
        }
    }
}
