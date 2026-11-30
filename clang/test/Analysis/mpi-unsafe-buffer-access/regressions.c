// Unusual buffers for the unsafe buffer access check: buffers or accesses
// without a memory region (these used to crash), and buffers of unknown origin.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

// MPI_IN_PLACE is a null pointer, so its message has no memory region.
void ireduce_write_with_in_place_send_buffer(void) {
  int buf[4] = {0};
  MPI_Request req;
  MPI_Ireduce(MPI_IN_PLACE, buf, 4, MPI_INT, MPI_SUM, 0, MPI_COMM_WORLD, &req);
  buf[0] = 1; // no-crash
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

// An access through a concrete address has no memory region either.
void isend_write_concrete_address(void) {
  int x = 0;
  MPI_Request req;
  MPI_Isend(&x, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  *(volatile int *)0x1000 = 1; // no-crash
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

// A buffer pointer of unknown origin.
void isend_write_buffer_of_unknown_origin(int **pp) {
  MPI_Request req;
  MPI_Isend(*pp, 4, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  (*pp)[1] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

// A buffer whose type differs from the MPI datatype.
void isend_write_buffer_with_mismatched_datatype(void) {
  double d = 0;
  MPI_Request req;
  MPI_Isend(&d, 2, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  d = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}
