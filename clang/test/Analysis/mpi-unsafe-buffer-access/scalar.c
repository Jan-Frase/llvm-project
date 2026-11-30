// Unsafe buffer accesses on scalar buffers: which accesses are allowed while a
// point-to-point operation is pending.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

//===----------------------------------------------------------------------===//
// Send buffers: the data is read by MPI, so writes are unsafe, reads are fine.
//===----------------------------------------------------------------------===//

void isend_write(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_read(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  int y = x; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_compound_assign(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x += 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_increment(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x++; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_through_alias(void) {
  int x = 0;
  int *p = &x;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  *p = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

static void write_through_param(int *p) {
  *p = 1; // expected-warning{{Write to locked buffer}}
}

void isend_write_in_callee(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  write_through_param(&x);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_other_variable(void) {
  int x = 0, y = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  y = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

int global_buffer;

void isend_write_global(void) {
  MPI_Request req;
  MPI_Isend(&global_buffer, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  global_buffer = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_through_param(int *buf) {
  MPI_Request req;
  MPI_Isend(buf, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  *buf = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

// The other send modes lock the buffer in the same way.

void issend_write(void) {
  int x = 0;
  MPI_Request req;
  MPI_Issend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void ibsend_write(void) {
  int x = 0;
  MPI_Request req;
  MPI_Ibsend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irsend_write(void) {
  int x = 0;
  MPI_Request req;
  MPI_Irsend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // FIXME: MPI_Irsend is missing from the classifier's list of nonblocking
  // functions, so the buffer is not locked and the wait looks unmatched.
  x = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE); // expected-warning{{Request 'req' has no matching nonblocking call}}
}

//===----------------------------------------------------------------------===//
// Receive buffers: the data is written by MPI, so reads and writes are unsafe.
//===----------------------------------------------------------------------===//

void irecv_write(void) {
  int x = 0;
  MPI_Request req;
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read(void) {
  int x = 0;
  MPI_Request req;
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  int y = x; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_in_condition(void) {
  int x = 0;
  MPI_Request req;
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  if (x) { // expected-warning{{Read from locked buffer}}
  }
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_other_variable(void) {
  int x = 0, y = 0;
  MPI_Request req;
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  int z = y; // no-warning
  (void)z;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Blocking operations complete before returning and never lock a buffer.
//===----------------------------------------------------------------------===//

void send_write_after_return(void) {
  int x = 0;
  MPI_Send(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD);
  x = 1; // no-warning
}

void recv_read_after_return(void) {
  int x = 0;
  MPI_Recv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
  int y = x; // no-warning
  (void)y;
}
