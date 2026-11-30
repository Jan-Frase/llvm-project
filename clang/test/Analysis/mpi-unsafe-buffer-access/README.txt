Tests for the unsafe buffer access check of optin.mpi.MPI-Checker: accessing a
buffer while a nonblocking MPI operation that uses it is still pending.

Files (one topic each):
  scalar.c              scalar buffers, read/write rules per operation
  request-lifetime.c    when a buffer becomes locked and unlocked again
  struct.c              structs, unions, fields and arrays of structs
  array-concrete.c      arrays with concrete indices, windows and counts
  array-symbolic.c      arrays with symbolic indices, windows and counts
  array-symbolic-z3.c   runs array-symbolic.c with the Z3 constraint solver
  collective.c          nonblocking collective operations
  regressions.c         unusual buffers: no region (crash fixes), unknown origin

Function names follow  <operation>_<access>_<situation>, e.g.
  isend_write_inside_window   MPI_Isend pending, write inside the sent part
  irecv_read_after_wait       MPI_Irecv completed, then read
<operation> is the MPI call that locks the buffer (or two of them, e.g.
isend_irecv_...), <access> is read, write, or access when a test does both.
The _<situation> part is left out for the basic case (e.g. isend_write).
Helper functions are static and do not follow the scheme.

Expectations are written next to the access:
  // expected-warning{{...}}   reported with every constraint solver
  // z3-warning{{...}}         only reported with Z3 (array-symbolic-z3.c)
  // no-warning                must not be reported
A "// FIXME:" comment marks lines where the current behaviour is known to be
wrong; the directive on that line records the current behaviour, so fixing the
checker makes the test fail and the expectation has to be updated.

The "may overlap" cases (the access can, but need not, touch the locked part)
are currently never reported. They are kept as no-warning tests so a change in
that design decision is visible.
