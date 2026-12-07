/*
 * Student collection manager.
 * Uses only <stdio.h> and <stdlib.h>.
 *
 * File format (one student per line, fields separated by ';'):
 *     name;age;group;average
 */

#include <stdio.h>
#include <stdlib.h>

#define NAME_LEN 50

typedef struct {
    char  name[NAME_LEN];
    int   age;
    int   group;
    float avg;
} Student;

/* Dynamic collection */
Student *list  = NULL;
int      count = 0;

/* ---------- helpers ---------- */

/* Simple string compare (replacement for strcmp) */
int str_cmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

/* Discard the rest of the input line */
void clear_input(void)
{
    int c;
    while ((c = getchar()) != '\n' && c != EOF) ;
}

/* Append one student to the dynamic array */
int add_to_list(Student s)
{
    Student *tmp = realloc(list, (count + 1) * sizeof(Student));
    if (tmp == NULL) {
        printf("Out of memory!\n");
        return 0;
    }
    list = tmp;
    list[count++] = s;
    return 1;
}

/* Read the fields of one student from the keyboard */
void input_student(Student *s)
{
    printf("Name: ");
    scanf(" %49[^\n]", s->name);
    printf("Age: ");
    scanf("%d", &s->age);
    printf("Group: ");
    scanf("%d", &s->group);
    printf("Average grade: ");
    scanf("%f", &s->avg);
    clear_input();
}

void print_header(void)
{
    printf("%-5s %-25s %5s %7s %8s\n", "#", "Name", "Age", "Group", "Average");
    printf("------------------------------------------------------\n");
}

void print_student(int i, Student *s)
{
    printf("%-5d %-25s %5d %7d %8.2f\n", i + 1, s->name, s->age, s->group, s->avg);
}

/* ---------- menu actions ---------- */

void read_keyboard(void)
{
    int n, i;
    printf("How many students to enter? ");
    if (scanf("%d", &n) != 1 || n < 1) {
        clear_input();
        printf("Invalid number.\n");
        return;
    }
    for (i = 0; i < n; i++) {
        Student s;
        printf("--- Student %d ---\n", i + 1);
        input_student(&s);
        if (!add_to_list(s)) return;
    }
}

void read_file(void)
{
    char fname[100];
    FILE *f;
    Student s;
    int loaded = 0;

    printf("File name: ");
    scanf(" %99[^\n]", fname);
    clear_input();

    f = fopen(fname, "r");
    if (f == NULL) {
        printf("Cannot open file.\n");
        return;
    }
    while (fscanf(f, " %49[^;];%d;%d;%f", s.name, &s.age, &s.group, &s.avg) == 4) {
        if (!add_to_list(s)) break;
        loaded++;
    }
    fclose(f);
    printf("Loaded %d student(s).\n", loaded);
}

void display(void)
{
    int i;
    if (count == 0) {
        printf("The list is empty.\n");
        return;
    }
    print_header();
    for (i = 0; i < count; i++)
        print_student(i, &list[i]);
}

void write_file(void)
{
    char fname[100];
    FILE *f;
    int i;

    printf("File name: ");
    scanf(" %99[^\n]", fname);
    clear_input();

    f = fopen(fname, "w");
    if (f == NULL) {
        printf("Cannot open file.\n");
        return;
    }
    for (i = 0; i < count; i++)
        fprintf(f, "%s;%d;%d;%.2f\n", list[i].name, list[i].age, list[i].group, list[i].avg);
    fclose(f);
    printf("Saved %d student(s).\n", count);
}

/* Comparison functions for qsort */
int cmp_name(const void *a, const void *b)
{
    return str_cmp(((Student *)a)->name, ((Student *)b)->name);
}
int cmp_age(const void *a, const void *b)
{
    return ((Student *)a)->age - ((Student *)b)->age;
}
int cmp_group(const void *a, const void *b)
{
    return ((Student *)a)->group - ((Student *)b)->group;
}
int cmp_avg(const void *a, const void *b)
{
    float x = ((Student *)a)->avg, y = ((Student *)b)->avg;
    return (x < y) ? -1 : (x > y);
}

void sort_list(void)
{
    int choice;
    if (count < 2) {
        printf("Nothing to sort.\n");
        return;
    }
    printf("Sort by: 1) Name  2) Age  3) Group  4) Average grade\nChoice: ");
    scanf("%d", &choice);
    clear_input();

    switch (choice) {
    case 1: qsort(list, count, sizeof(Student), cmp_name);  break;
    case 2: qsort(list, count, sizeof(Student), cmp_age);   break;
    case 3: qsort(list, count, sizeof(Student), cmp_group); break;
    case 4: qsort(list, count, sizeof(Student), cmp_avg);   break;
    default: printf("Invalid choice.\n"); return;
    }
    printf("Sorted.\n");
    display();
}

void delete_student(void)
{
    int idx, i;
    Student *tmp;

    display();
    if (count == 0) return;

    printf("Number of the student to delete (1-%d): ", count);
    scanf("%d", &idx);
    clear_input();
    if (idx < 1 || idx > count) {
        printf("Invalid number.\n");
        return;
    }
    for (i = idx - 1; i < count - 1; i++)   /* shift elements left */
        list[i] = list[i + 1];
    count--;

    if (count == 0) {
        free(list);
        list = NULL;
    } else {
        tmp = realloc(list, count * sizeof(Student));
        if (tmp != NULL) list = tmp;
    }
    printf("Deleted.\n");
}

void add_student(void)
{
    Student s;
    input_student(&s);
    if (add_to_list(s)) printf("Added.\n");
}

void modify_student(void)
{
    int idx, field;
    Student *s;

    display();
    if (count == 0) return;

    printf("Number of the student to modify (1-%d): ", count);
    scanf("%d", &idx);
    clear_input();
    if (idx < 1 || idx > count) {
        printf("Invalid number.\n");
        return;
    }
    s = &list[idx - 1];

    printf("Modify: 1) Name  2) Age  3) Group  4) Average grade  5) All\nChoice: ");
    scanf("%d", &field);
    switch (field) {
    case 1: printf("New name: ");          scanf(" %49[^\n]", s->name); break;
    case 2: printf("New age: ");           scanf("%d", &s->age);        break;
    case 3: printf("New group: ");         scanf("%d", &s->group);      break;
    case 4: printf("New average grade: "); scanf("%f", &s->avg);        break;
    case 5: clear_input(); input_student(s); printf("Modified.\n"); return;
    default: clear_input(); printf("Invalid choice.\n"); return;
    }
    clear_input();
    printf("Modified.\n");
}

void filter_list(void)
{
    int choice, i, found = 0;
    int ivalue = 0;
    float fvalue = 0;

    if (count == 0) {
        printf("The list is empty.\n");
        return;
    }
    printf("Filter: 1) By group  2) Age >= value  3) Average grade >= value\nChoice: ");
    scanf("%d", &choice);
    printf("Value: ");
    if (choice == 3) scanf("%f", &fvalue);
    else             scanf("%d", &ivalue);
    clear_input();

    print_header();
    for (i = 0; i < count; i++) {
        int match = (choice == 1 && list[i].group == ivalue) ||
                    (choice == 2 && list[i].age   >= ivalue) ||
                    (choice == 3 && list[i].avg   >= fvalue);
        if (match) {
            print_student(i, &list[i]);
            found++;
        }
    }
    printf("Found: %d\n", found);
}

/* ---------- main ---------- */

int main(void)
{
    int choice;

    do {
        printf("\n===== STUDENT MANAGER =====\n");
        printf("1. Read students from keyboard\n");
        printf("2. Read students from file\n");
        printf("3. Display students\n");
        printf("4. Write students to file\n");
        printf("5. Sort students\n");
        printf("6. Delete a student\n");
        printf("7. Add a student\n");
        printf("8. Modify a student\n");
        printf("9. Filter students\n");
        printf("0. Exit\n");
        printf("Choice: ");

        if (scanf("%d", &choice) != 1) {
            if (feof(stdin)) break;
            clear_input();
            choice = -1;
        }

        switch (choice) {
        case 1: read_keyboard();  break;
        case 2: read_file();      break;
        case 3: display();        break;
        case 4: write_file();     break;
        case 5: sort_list();      break;
        case 6: delete_student(); break;
        case 7: add_student();    break;
        case 8: modify_student(); break;
        case 9: filter_list();    break;
        case 0: printf("Bye!\n"); break;
        default: printf("Unknown option.\n");
        }
    } while (choice != 0);

    free(list);
    return 0;
}
