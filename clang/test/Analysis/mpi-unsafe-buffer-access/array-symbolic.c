// Unsafe buffer accesses on arrays where the index, the start of the locked
// window or the count is symbolic.
//
// An access is reported when it MUST overlap the locked window
// [start, start + count) on the current path. Accesses that MAY overlap are
// not reported (see the "may overlap" section).
//
// Some cases need symbol-vs-symbol reasoning that only the Z3 solver can do;
// they use the 'z3' prefix and are checked by array-symbolic-z3.c.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

void *malloc(unsigned long);
void free(void *);

//===----------------------------------------------------------------------===//
// Symbolic index, concrete window: must overlap.
//===----------------------------------------------------------------------===//

void isend_write_index_constrained_to_buffer(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_pinned_to_value(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i != 4)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_inside_window(int i) {
  int buf[100] = {0};
  MPI_Request req;
  if (i < 12 || i > 17)
    return;
  MPI_Isend(buf + 10, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_covering_exact_window(int i) {
  int buf[100] = {0};
  MPI_Request req;
  if (i < 10 || i > 19)
    return;
  MPI_Isend(buf + 10, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_index_constrained_to_buffer(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Irecv(buf, 10, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  int y = buf[i]; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_heap_index_constrained_to_window(int i) {
  int *buf = (int *)malloc(100 * sizeof(int));
  if (!buf)
    return;
  if (i < 0 || i >= 50)
    return;
  MPI_Request req;
  MPI_Isend(buf, 50, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  free(buf);
}

void isend_write_in_loop_over_window(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  for (int i = 0; i < 10; ++i)
    buf[i] = i; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Index types other than int (the index is converted to the array index type).
//===----------------------------------------------------------------------===//

void isend_write_unsigned_index(unsigned u) {
  int buf[10] = {0};
  MPI_Request req;
  if (u >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[u] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_short_index(short s) {
  int buf[10] = {0};
  MPI_Request req;
  if (s < 0 || s >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[s] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_long_index(long l) {
  int buf[10] = {0};
  MPI_Request req;
  if (l < 0 || l >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[l] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Symbolic index, concrete window: cannot overlap.
//===----------------------------------------------------------------------===//

void isend_write_index_before_window(int i) {
  int buf[100] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf + 10, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_after_window(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 5 || i >= 10)
    return;
  MPI_Isend(buf, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_equal_to_window_end(int i) {
  int buf[20] = {0};
  MPI_Request req;
  if (i != 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_negative_index(int i) {
  int buf[20] = {0};
  MPI_Request req;
  if (i < -5 || i >= 0)
    return;
  MPI_Isend(buf + 10, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[10 + i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_read_index_constrained_to_buffer(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  int y = buf[i]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_into_other_array(int i) {
  int buf[10] = {0}, other[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  other[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_after_wait(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  buf[i] = 1; // no-warning
}

void isend_write_index_with_zero_count(int i) {
  int buf[10] = {0};
  MPI_Request req;
  if (i < 0 || i >= 10)
    return;
  MPI_Isend(buf, 0, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Symbolic count or start of the window.
// The symbols are only used by the MPI call; the checker has to keep them
// alive, otherwise their constraints are lost before the access.
//===----------------------------------------------------------------------===//

// void clang_analyzer_printState(void);

void isend_write_concrete_index_symbolic_count(int n) {
  int buf[100] = {0};
  MPI_Request req;
  if (n < 10 || n > 100)
    return;
  // clang_analyzer_printState();
  MPI_Isend(buf, n, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // clang_analyzer_printState();
  buf[5] = 1;  // expected-warning{{Write to locked buffer}}
  buf[99] = 1; // no-warning (may overlap)
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_concrete_index_symbolic_start(int a) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 0 || a > 10)
    return;
  MPI_Isend(buf + a, 20, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[15] = 1; // expected-warning{{Write to locked buffer}}
  buf[50] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_at_symbolic_start(int a, int n) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 0 || a > 50 || n < 1 || n > 50)
    return;
  MPI_Isend(buf + a, n, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[a] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_symbolic_offset_from_symbolic_start(int a) {
  int buf[200] = {0};
  MPI_Request req;
  if (a < 0 || a > 100)
    return;
  MPI_Isend(buf + a, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // The range solver cannot prove (a + 3) >= a.
  buf[a + 3] = 1; // z3-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_fully_symbolic_window(int a, int b, int c) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 0 || a > 10)
    return;
  if (b < 20 || b > 30)
    return;
  if (c < 10 || c > 19)
    return;
  // The window [a, a + b) always covers [10, 20), so c is always inside it.
  // The range solver cannot compare c with a and a + b.
  MPI_Isend(buf + a, b, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[c] = 1; // z3-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_one_past_symbolic_window(int a, int n) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 0 || a > 10 || n < 1 || n > 10)
    return;
  MPI_Isend(buf + a, n, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[a + n] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_before_symbolic_window(int a, int i) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 10 || a > 20 || i < 0 || i >= 10)
    return;
  MPI_Isend(buf + a, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// May overlap: the access touches the window for some values only.
// Not reported (design decision). Keep these to notice when that changes.
//===----------------------------------------------------------------------===//

void isend_write_unconstrained_index(int i) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_straddling_window_end(int i) {
  int buf[20] = {0};
  MPI_Request req;
  if (i < 5 || i >= 15)
    return;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_index_straddling_window_start(int i) {
  int buf[20] = {0};
  MPI_Request req;
  if (i < 5 || i >= 15)
    return;
  MPI_Isend(buf + 10, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_concrete_index_unconstrained_count(int n) {
  int buf[100] = {0};
  MPI_Request req;
  MPI_Isend(buf, n, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[5] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_concrete_index_partly_constrained_start(int a) {
  int buf[100] = {0};
  MPI_Request req;
  if (a < 0 || a > 20)
    return;
  MPI_Isend(buf + a, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[15] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_unconstrained_index_and_window(int a, int n, int i) {
  int buf[100] = {0};
  MPI_Request req;
  MPI_Isend(buf + a, n, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[i] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_unconstrained_index(int i) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Irecv(buf, 10, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  int y = buf[i]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}
