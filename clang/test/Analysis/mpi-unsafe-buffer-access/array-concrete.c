// Unsafe buffer accesses on arrays with concrete indices, windows and counts.
// The locked part of an array is the window [start, start + count).
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

void *malloc(unsigned long);
void free(void *);

//===----------------------------------------------------------------------===//
// The whole array is locked.
//===----------------------------------------------------------------------===//

void isend_write_first_element(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[0] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_middle_element(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[5] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_last_element(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[9] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_read_element(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  int y = buf[5]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_element(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Irecv(buf, 10, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  int y = buf[5]; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_via_pointer_arithmetic(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  *(buf + 3) = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_via_dereference(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  *buf = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_other_array(void) {
  int buf[10] = {0}, other[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  other[5] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Only a window of the array is locked.
//===----------------------------------------------------------------------===//

void isend_write_window_boundaries(void) {
  int buf[200] = {0};
  MPI_Request req;
  MPI_Isend(buf + 50, 100, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[49] = 1;  // no-warning
  buf[50] = 1;  // expected-warning{{Write to locked buffer}}
  buf[149] = 1; // expected-warning{{Write to locked buffer}}
  buf[150] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_window_given_as_address_of_element(void) {
  int buf[200] = {0};
  MPI_Request req;
  MPI_Isend(&buf[50], 100, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[49] = 1; // no-warning
  buf[66] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_prefix_window(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[4] = 1; // expected-warning{{Write to locked buffer}}
  buf[5] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_single_element_window(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(&buf[3], 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[2] = 1; // no-warning
  buf[3] = 1; // expected-warning{{Write to locked buffer}}
  buf[4] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_two_windows_of_same_array(void) {
  int buf[20] = {0};
  MPI_Request req_a, req_b;
  MPI_Isend(buf, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req_a);
  MPI_Isend(buf + 10, 5, MPI_INT, 1, 0, MPI_COMM_WORLD, &req_b);
  buf[2] = 1;  // expected-warning{{Write to locked buffer}}
  buf[7] = 1;  // no-warning
  buf[12] = 1; // expected-warning{{Write to locked buffer}}
  buf[17] = 1; // no-warning
  MPI_Wait(&req_a, MPI_STATUS_IGNORE);
  MPI_Wait(&req_b, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// A count of zero locks nothing.
//===----------------------------------------------------------------------===//

void isend_write_after_zero_count_send(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend(buf + 2, 0, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[3] = 1; // no-warning
  // FIXME: Nothing is locked, but the access hits the exact start region of
  // the window and that case is reported before the count is considered.
  buf[2] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Heap buffers.
//===----------------------------------------------------------------------===//

void isend_write_heap_buffer(void) {
  int *buf = (int *)malloc(100 * sizeof(int));
  if (!buf)
    return;
  MPI_Request req;
  MPI_Isend(buf, 50, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[10] = 1; // expected-warning{{Write to locked buffer}}
  buf[60] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  free(buf);
}

void isend_write_heap_buffer_window(void) {
  int *buf = (int *)malloc(100 * sizeof(int));
  if (!buf)
    return;
  MPI_Request req;
  MPI_Isend(buf + 20, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[19] = 1; // no-warning
  buf[25] = 1; // expected-warning{{Write to locked buffer}}
  buf[30] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  free(buf);
}

void isend_write_variable_length_array(void) {
  int size = 512;
  int buf[size];
  MPI_Request req;
  MPI_Isend(buf + size / 2 - 1, size / 2, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  buf[254] = 1; // no-warning
  buf[255] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_backwards_through_pointer(void) {
  int buf[512] = {0};
  MPI_Request req;
  MPI_Isend(buf + 255, 256, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // The first iteration writes buf[255], the start of the window.
  for (int *p = &buf[255]; p != buf; --p)
    *p = 0; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Rows allocated separately and reached through an array of pointers.
//===----------------------------------------------------------------------===//

void isend_write_heap_row(void) {
  int *rows[3];
  for (int r = 0; r < 3; ++r) {
    rows[r] = (int *)malloc(100 * sizeof(int));
    if (!rows[r])
      return;
  }
  MPI_Request req;
  MPI_Isend(rows[2], 100, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  rows[2][32] = 1; // expected-warning{{Write to locked buffer}}
  rows[1][32] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  for (int r = 0; r < 3; ++r)
    free(rows[r]);
}

//===----------------------------------------------------------------------===//
// Multi-dimensional arrays.
//===----------------------------------------------------------------------===//

void isend_write_locked_row(void) {
  int m[4][4] = {0};
  MPI_Request req;
  MPI_Isend(m[1], 4, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  m[1][2] = 1; // expected-warning{{Write to locked buffer}}
  m[2][2] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_whole_matrix(void) {
  int m[4][4] = {0};
  MPI_Request req;
  MPI_Isend(m, 16, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  m[0][1] = 1; // expected-warning{{Write to locked buffer}}
  // FIXME: Only row 0 is recognised as locked. The buffer 'm' decays to the
  // first row, and other rows are separate element regions of 'm'.
  m[2][1] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Accesses through a different element type.
//===----------------------------------------------------------------------===//

void isend_write_bytes_of_locked_int_array(void) {
  int buf[10] = {0};
  char *bytes = (char *)buf;
  MPI_Request req;
  MPI_Isend(buf, 10, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // FIXME: Byte 3 lies inside buf[0]. The indices of differently typed
  // element regions are not compared (that would need byte offsets).
  bytes[3] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_int_of_locked_byte_buffer(void) {
  int buf[10] = {0};
  MPI_Request req;
  MPI_Isend((char *)buf, 40, MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  // FIXME: buf[2] covers bytes 8..11, inside the 40 locked bytes.
  buf[2] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}
