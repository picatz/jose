// A fresh worker gives each verifier its own runtime and memory.
importScripts('wasm_exec.js');

self.onmessage = async ({data: {lib, samples}}) => {
  try {
    self.fixtures = await (await fetch('fixtures')).text();
    const go = new Go();
    go.argv = [lib, String(samples)];
    let code, output = '';
    go.exit = value => { code = value; };
    console.log = text => { output += text + '\n'; };
    const {instance} = await WebAssembly.instantiateStreaming(fetch(lib + '.wasm'), go.importObject);
    await go.run(instance);
    if (code !== 0) throw new Error(output || 'exit ' + code);
    postMessage(output);
  } catch (error) {
    postMessage('ERROR ' + error);
  }
};
