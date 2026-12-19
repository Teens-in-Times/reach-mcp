  function emitReturnValue(value) {
    if (explicitOutputCalled || value === undefined) {
      return;
    }
    return emitSingleValue(value);
  }

  function as_settled(promises) {
    let ready = [];
    let pending = 0;
    let wake;
    let closed = false;

    function settle(result) {
      pending--;
      if (closed) return;
      apply(arrPush, ready, [result]);
      if (wake) {
        const resolve = wake;
        wake = undefined;
        resolve();
      }
    }

    const keyed = promises instanceof NativeMap;
    let position = 0;
    try {
      for (const entry of promises) {
        const [index, promise] = keyed ? entry : [position++, entry];
        pending++;
        const resolved = apply(promiseResolve, NativePromise, [promise]);
        apply(promiseThen, resolved, [
          (value) => settle({ index, status: "fulfilled", value }),
          (reason) => settle({ index, status: "rejected", reason }),
        ]);
      }
    } catch (error) {
      closed = true;
      throw error;
    }

    return (async function* () {
      try {
        while (pending > 0 || ready.length > 0) {
          if (ready.length === 0) {
            await new NativePromise((resolve) => {
              wake = resolve;
            });
          }
          const batch = ready;
          ready = [];
          for (let i = 0; i < batch.length; i++) {
            yield batch[i];
          }
        }
      } finally {
        closed = true;
        ready = [];
      }
    })();
  }

  async function stream_settled(promises, emit) {
    if (typeof emit !== "function") {
      throw new NativeTypeError("stream_settled requires a callback");
    }
    for await (const result of as_settled(promises)) {
      await emit(result);
    }
  }
