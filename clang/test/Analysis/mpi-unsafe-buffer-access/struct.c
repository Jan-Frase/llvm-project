// Unsafe buffer accesses on structs, unions and their fields.
//
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -verify %s

#include "../MPIMock.h"

struct Inner {
  int a;
  int b;
};

struct Outer {
  int x;
  struct Inner inner;
  int data[4];
};

union Value {
  int i;
  float f;
};

//===----------------------------------------------------------------------===//
// The whole struct is locked: every field is part of the buffer.
//===----------------------------------------------------------------------===//

void isend_write_field_of_locked_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  s.x = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_read_field_of_locked_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  int y = s.x; // no-warning
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void irecv_read_field_of_locked_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Irecv(&s, sizeof(s), MPI_BYTE, 0, 0, MPI_COMM_WORLD, &req);
  int y = s.x; // expected-warning{{Read from locked buffer}}
  (void)y;
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_nested_field_of_locked_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  s.inner.b = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_array_field_of_locked_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  s.data[2] = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_field_through_pointer(void) {
  struct Outer s = {0};
  struct Outer *p = &s;
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  p->inner.a = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_other_struct(void) {
  struct Outer s = {0}, t = {0};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  t.x = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_whole_locked_struct(void) {
  struct Inner s = {0}, t = {1, 2};
  MPI_Request req;
  MPI_Isend(&s, sizeof(s), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  s = t; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_field_of_struct_sent_with_derived_datatype(void) {
  struct Inner s = {0};
  int blocklengths[2] = {1, 1};
  MPI_Aint offsets[2] = {0, sizeof(int)};
  MPI_Datatype types[2] = {MPI_INT, MPI_INT};
  MPI_Datatype inner_type;
  MPI_Type_create_struct(2, blocklengths, offsets, types, &inner_type);
  MPI_Type_commit(&inner_type);
  MPI_Request req;
  MPI_Isend(&s, 1, inner_type, 1, 0, MPI_COMM_WORLD, &req);
  s.b = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
  MPI_Type_free(&inner_type);
}

//===----------------------------------------------------------------------===//
// Only one field is locked: the other fields are free.
//===----------------------------------------------------------------------===//

void isend_write_locked_field(void) {
  struct Inner s = {0};
  MPI_Request req;
  MPI_Isend(&s.a, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  s.a = 1; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_sibling_of_locked_field(void) {
  struct Inner s = {0};
  MPI_Request req;
  MPI_Isend(&s.a, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  s.b = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_field_inside_locked_nested_struct(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(&s.inner, sizeof(s.inner), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  s.inner.a = 1; // expected-warning{{Write to locked buffer}}
  s.x = 1;       // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_struct_containing_locked_field(void) {
  struct Inner s = {0}, t = {1, 2};
  MPI_Request req;
  MPI_Isend(&s.a, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // FIXME: Assigning the whole struct also overwrites the locked field 's.a'.
  s = t; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_inside_locked_array_field(void) {
  struct Outer s = {0};
  MPI_Request req;
  MPI_Isend(s.data, 2, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  s.data[1] = 1; // expected-warning{{Write to locked buffer}}
  s.data[2] = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Arrays of structs.
//===----------------------------------------------------------------------===//

void isend_write_field_of_locked_array_element(void) {
  struct Inner arr[4] = {0};
  MPI_Request req;
  MPI_Isend(&arr[1], sizeof(arr[1]), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  arr[1].a = 1; // expected-warning{{Write to locked buffer}}
  arr[2].a = 1; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

//===----------------------------------------------------------------------===//
// Unions: all members share the same memory.
//===----------------------------------------------------------------------===//

void isend_write_other_member_of_locked_union(void) {
  union Value v = {0};
  MPI_Request req;
  MPI_Isend(&v, sizeof(v), MPI_BYTE, 1, 0, MPI_COMM_WORLD, &req);
  v.f = 1.0f; // expected-warning{{Write to locked buffer}}
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}

void isend_write_other_member_of_union_with_locked_member(void) {
  union Value v = {0};
  MPI_Request req;
  MPI_Isend(&v.i, 1, MPI_INT, 1, 0, MPI_COMM_WORLD, &req);
  // FIXME: 'v.f' occupies the same memory as the locked member 'v.i'.
  v.f = 1.0f; // no-warning
  MPI_Wait(&req, MPI_STATUS_IGNORE);
}
