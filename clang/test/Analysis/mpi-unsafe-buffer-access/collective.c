// Unsafe buffer accesses with nonblocking collective operations.
// Send buffers are write-locked, receive buffers are fully locked.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

//===----------------------------------------------------------------------===//
// MPI_Ibcast: the root sends the buffer, all other ranks receive into it.
//===----------------------------------------------------------------------===//

void ibcast_write(void) {
  int buf[4] = {0};
  MPI_Request req;
  MPI_Ibcast(buf, 4, MPI_INT, 0, MPI_COMM_WORLD, &req);
  buf[1] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void ibcast_read(void) {
  int buf[4] = {0};
  MPI_Request req;
  MPI_Ibcast(buf, 4, MPI_INT, 0, MPI_COMM_WORLD, &req);
  // FIXME: On non-root ranks MPI receives into the buffer, so reading is
  // unsafe unless the rank is known to be the root.
  int y = buf[1]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// MPI_Igather: every rank sends, the root receives.
//===----------------------------------------------------------------------===//

void igather_write_send_buffer(void) {
  int send[2] = {0}, recv[8] = {0};
  MPI_Request req;
  MPI_Igather(send, 2, MPI_INT, recv, 2, MPI_INT, 0, MPI_COMM_WORLD, &req);
  send[0] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void igather_read_send_buffer(void) {
  int send[2] = {0}, recv[8] = {0};
  MPI_Request req;
  MPI_Igather(send, 2, MPI_INT, recv, 2, MPI_INT, 0, MPI_COMM_WORLD, &req);
  int y = send[0]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void igather_read_recv_buffer(void) {
  int send[2] = {0}, recv[8] = {0};
  MPI_Request req;
  MPI_Igather(send, 2, MPI_INT, recv, 2, MPI_INT, 0, MPI_COMM_WORLD, &req);
  // FIXME: The receive buffer of MPI_Igather is not locked.
  int y = recv[0]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// MPI_Iallgather: every rank sends and receives.
//===----------------------------------------------------------------------===//

void iallgather_write_send_buffer(void) {
  int send[2] = {0}, recv[8] = {0};
  MPI_Request req;
  MPI_Iallgather(send, 2, MPI_INT, recv, 2, MPI_INT, MPI_COMM_WORLD, &req);
  send[1] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void iallgather_read_recv_buffer(void) {
  int send[2] = {0}, recv[8] = {0};
  MPI_Request req;
  MPI_Iallgather(send, 2, MPI_INT, recv, 2, MPI_INT, MPI_COMM_WORLD, &req);
  int y = recv[1]; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// MPI_Iscatter: the root sends, every rank receives.
//===----------------------------------------------------------------------===//

void iscatter_read_recv_buffer(void) {
  int send[8] = {0}, recv[2] = {0};
  MPI_Request req;
  MPI_Iscatter(send, 2, MPI_INT, recv, 2, MPI_INT, 0, MPI_COMM_WORLD, &req);
  int y = recv[0]; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void iscatter_write_send_buffer(void) {
  int send[8] = {0}, recv[2] = {0};
  MPI_Request req;
  MPI_Iscatter(send, 2, MPI_INT, recv, 2, MPI_INT, 0, MPI_COMM_WORLD, &req);
  // FIXME: The send buffer of MPI_Iscatter is not locked.
  send[0] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// MPI_Ireduce / MPI_Iallreduce.
//===----------------------------------------------------------------------===//

void ireduce_write_send_buffer(void) {
  int send[4] = {0}, recv[4] = {0};
  MPI_Request req;
  MPI_Ireduce(send, recv, 4, MPI_INT, MPI_SUM, 0, MPI_COMM_WORLD, &req);
  send[2] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void ireduce_read_recv_buffer(void) {
  int send[4] = {0}, recv[4] = {0};
  MPI_Request req;
  MPI_Ireduce(send, recv, 4, MPI_INT, MPI_SUM, 0, MPI_COMM_WORLD, &req);
  // FIXME: The receive buffer of MPI_Ireduce is not locked.
  int y = recv[2]; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void iallreduce_write_send_buffer(void) {
  int send[4] = {0}, recv[4] = {0};
  MPI_Request req;
  MPI_Iallreduce(send, recv, 4, MPI_INT, MPI_SUM, MPI_COMM_WORLD, &req);
  send[0] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void iallreduce_read_recv_buffer(void) {
  int send[4] = {0}, recv[4] = {0};
  MPI_Request req;
  MPI_Iallreduce(send, recv, 4, MPI_INT, MPI_SUM, MPI_COMM_WORLD, &req);
  int y = recv[3]; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void iallreduce_write_after_wait(void) {
  int send[4] = {0}, recv[4] = {0};
  MPI_Request req;
  MPI_Iallreduce(send, recv, 4, MPI_INT, MPI_SUM, MPI_COMM_WORLD, &req);
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  send[0] = 1; // no-warning
  recv[0] = 1; // no-warning
}
