// Runs array-symbolic.c with the Z3 constraint solver. Z3 can decide the
// symbol-vs-symbol comparisons that the default range solver cannot, so the
// lines marked 'z3-warning' are reported in addition to 'expected-warning'.
//
// REQUIRES: z3
// RUN: %clang_analyze_cc1 -analyzer-checker=core,optin.mpi.MPI-Checker \
// RUN:   -analyzer-constraints=unsupported-z3 \
// RUN:   -verify=expected,z3 %S/array-symbolic.c
