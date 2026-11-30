// When does a buffer become locked, and when is it released again?
// Covers waits, tests, request reuse and several requests at once.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

//===----------------------------------------------------------------------===//
// Before the operation starts and after it completed, the buffer is free.
//===----------------------------------------------------------------------===//

void isend_write_before_start(void) {
  int x = 0;
  MPI_Request req;
  x = 1; // no-warning
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_after_wait(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  x = 1; // no-warning
}

void irecv_read_after_wait(void) {
  int x = 0;
  MPI_Request req;
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  int y = x; // no-warning
  (void)y;
}

void isend_write_after_waitall(void) {
  int x = 0, y = 0;
  MPI_Request reqs[2];
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &reqs[0]);
  MPI_Isend(&y, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &reqs[1]);
  MPI_Waitall(2, reqs, MPI_STATUSES_IGNORE);
  x = 1; // no-warning
  y = 1; // no-warning
}

void isend_write_between_waits(void) {
  int x = 0, y = 0;
  MPI_Request reqs[2];
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &reqs[0]);
  MPI_Isend(&y, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &reqs[1]);
  MPI_Wait(&reqs[0], MPI_STATUS_IGNORE);
  x = 1; // no-warning
  y = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&reqs[1], MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Waiting on an unrelated request does not release the buffer.
//===----------------------------------------------------------------------===//

void isend_write_after_wait_on_other_request(void) {
  int x = 0, y = 0;
  MPI_Request req_x, req_y;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req_x);
  MPI_Isend(&y, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req_y);
  MPI_Wait(&req_y, MPI_STATUS_IGNORE);
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req_x, MPI_STATUS_IGNORE);
}

void isend_irecv_access_after_recv_wait(void) {
  int x = 0;
  MPI_Request req_send, req_recv;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req_send);
  MPI_Irecv(&x, 1, MPI_INT, 0, 0, MPI_COMM_WORLD, &req_recv);
  MPI_Wait(&req_recv, MPI_STATUS_IGNORE);
  int y = x; // no-warning
  (void)y;
  x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req_send, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// MPI_Test completes the request only if it sets the flag.
//===----------------------------------------------------------------------===//

void isend_write_after_successful_test(void) {
  int x = 0;
  int flag = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Test(&req, &flag, MPI_STATUS_IGNORE);
  if (flag) {
    // FIXME: MPI_Test is not modelled. When it sets the flag the request is
    // complete and this write is safe.
    x = 1; // expected-warning{{Write to locked buffer}}
  }
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_after_failed_test(void) {
  int x = 0;
  int flag = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Test(&req, &flag, MPI_STATUS_IGNORE);
  if (!flag) {
    x = 1; // expected-warning{{Write to locked buffer}}
  }
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Reusing a request for a new operation.
//===----------------------------------------------------------------------===//

void isend_write_after_request_reused(void) {
  int x = 0, y = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  MPI_Isend(&y, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  x = 1; // no-warning
  y = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_after_request_overwritten(void) {
  int x = 0, y = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  MPI_Isend(&y, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req); // expected-warning{{Double nonblocking on request 'req'}}
  // Both writes are reported, but each on a different path: reporting the
  // double nonblocking call splits the path into one that keeps the old
  // request (x locked) and one with the new request (y locked).
  // FIXME: Both buffers are locked at the same time on a single path.
  x = 1; // expected-warning{{Write to locked buffer}}
  y = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_in_loop_after_wait(void) {
  int x = 0;
  MPI_Request req;
  for (int i = 0; i < 3; ++i) {
    MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
    MPI_Wait(&req, MPI_STATUS_IGNORE);
    x = i; // no-warning
  }
}

void isend_write_in_loop_before_wait(void) {
  int x = 0;
  MPI_Request req;
  for (int i = 0; i < 3; ++i) {
    MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
    x = i; // expected-warning{{Write to locked buffer}}
    MPI_Wait(&req, MPI_STATUS_IGNORE);
  }
}

//===----------------------------------------------------------------------===//
// The operation is only started on some paths.
//===----------------------------------------------------------------------===//

void isend_write_on_path_without_send(int rank) {
  int x = 0;
  MPI_Request req;
  if (rank == 0)
    MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  else
    x = 1; // no-warning
  if (rank == 0)
    MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_on_path_with_send(int rank) {
  int x = 0;
  MPI_Request req;
  if (rank == 0)
    MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  if (rank == 0)
    x = 1; // expected-warning{{Write to locked buffer}}
  if (rank == 0)
    MPI_Wait(&req, MPI_STATUS_IGNORE);
}

static void wait_on(MPI_Request *req) {
  MPI_Wait(req, MPI_STATUS_IGNORE);
}

void isend_write_after_callee_waits(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  wait_on(&req);
  x = 1; // no-warning
}
