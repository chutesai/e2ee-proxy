# Builds libe2ee.so from this directory alone: libe2ee.c, the vendored
# mlkem-native (third_party/mlkem-native) and the system's OpenSSL and zlib.
#
#   make                    build libe2ee.so
#   make test               build and run the C known-answer tests
#   make asan               the same tests under AddressSanitizer/UBSan
#   make OPENSSL_PREFIX=/usr/local/openresty/openssl3   link another OpenSSL

CC ?= cc
OPENSSL_PREFIX ?=
CPPFLAGS_OPENSSL = $(if $(OPENSSL_PREFIX),-I$(OPENSSL_PREFIX)/include)
LDFLAGS_OPENSSL = $(if $(OPENSSL_PREFIX),-L$(OPENSSL_PREFIX)/lib -Wl$(comma)-rpath$(comma)$(OPENSSL_PREFIX)/lib)
comma := ,

WARN = -Wall -Wextra -Wno-unused-function -Wno-unused-parameter
CFLAGS ?= -O2
BASE_CFLAGS = -std=c11 -fPIC -Ithird_party/mlkem-native -ffile-prefix-map=$(CURDIR)=. \
              -fstack-protector-strong -D_FORTIFY_SOURCE=2 $(WARN)
LDLIBS = -lcrypto -lz

SOURCES = libe2ee.c libe2ee.h $(wildcard third_party/mlkem-native/*.[ch] \
          third_party/mlkem-native/src/*.[ch] third_party/mlkem-native/src/*.inc \
          third_party/mlkem-native/src/fips202/*.[ch])

.PHONY: all test asan clean

all: libe2ee.so

libe2ee.so: $(SOURCES) exports.map
	$(CC) $(BASE_CFLAGS) $(CFLAGS) $(CPPFLAGS_OPENSSL) -shared \
	    -Wl,--version-script=exports.map -Wl,-z,relro,-z,now -Wl,--build-id=sha1 \
	    -o $@ libe2ee.c $(LDFLAGS_OPENSSL) $(LDLIBS)

test_vectors: tests/test_vectors.c tests/vectors.h $(SOURCES)
	$(CC) $(BASE_CFLAGS) $(CFLAGS) $(CPPFLAGS_OPENSSL) -I. -o $@ tests/test_vectors.c \
	    $(LDFLAGS_OPENSSL) $(LDLIBS)

test: test_vectors
	./test_vectors

test_vectors_asan: tests/test_vectors.c tests/vectors.h $(SOURCES)
	$(CC) -std=c11 -Ithird_party/mlkem-native $(WARN) -O1 -g -fno-omit-frame-pointer \
	    -fsanitize=address,undefined -fno-sanitize-recover=all $(CPPFLAGS_OPENSSL) -I. \
	    -o $@ tests/test_vectors.c $(LDFLAGS_OPENSSL) $(LDLIBS)

asan: test_vectors_asan
	./test_vectors_asan

clean:
	rm -f libe2ee.so test_vectors test_vectors_asan
