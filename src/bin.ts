#!/usr/bin/env node
import { run } from "./run.ts";

process.exitCode = await run(process.argv.slice(2), {
  cwd: process.cwd(),
  env: process.env,
  fetch,
  stdout: (text) => console.log(text),
  stderr: (text) => console.error(text),
});
