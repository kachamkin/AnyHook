# Student Manager (C)

Interactive console program that manages a dynamic collection of students
(name, age, group number, average grade).

## Build and run

```bash
gcc -std=c99 -Wall -Wextra -O2 -o students students.c
./students
```

## Menu

1. Read students from keyboard
2. Read students from file (append or replace)
3. Display all students
4. Write students to file
5. Sort (name, age, group, average grade, date of addition; asc/desc)
6. Delete a student (by ID or by position)
7. Add a student
8. Modify a student (Enter keeps the current value)
9. Filter (name contains, age range, group, grade range; result can be saved)
0. Exit

## File format

One student per line, fields separated by `;`. Lines starting with `#` are comments.

```
name;age;group;average
Ivan Petrov;19;101;4.50
```

See `sample_students.txt`.
