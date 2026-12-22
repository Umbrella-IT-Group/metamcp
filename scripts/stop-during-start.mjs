// Loaded ahead of the gateway's own modules (docker-entrypoint.sh). Node is
// process 1 there, and the kernel drops a signal that process 1 has no handler
// for, so a stop sent while the modules load would wait until Docker killed the
// container. Once the gateway has its own handler, this one leaves it to that.
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    if (process.listenerCount(signal) === 1) process.exit(0);
  });
}
