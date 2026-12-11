import { readdir, stat } from "node:fs/promises";
import path from "node:path";
import { spawn } from "node:child_process";

const rootDir = process.cwd();
const skippedDirectories = new Set([".git", "node_modules"]);

async function findJavaScriptFiles(directory) {
  const entries = await readdir(directory);
  const files = [];

  for (const entry of entries) {
    const fullPath = path.join(directory, entry);
    const stats = await stat(fullPath);

    if (stats.isDirectory()) {
      if (!skippedDirectories.has(entry)) {
        files.push(...await findJavaScriptFiles(fullPath));
      }
    } else if (stats.isFile() && entry.endsWith(".js")) {
      files.push(fullPath);
    }
  }

  return files;
}

async function checkFile(file) {
  await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--check", file], {
      cwd: rootDir,
      stdio: "inherit",
    });

    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`Syntax check failed: ${path.relative(rootDir, file)}`));
      }
    });
  });
}

try {
  const files = await findJavaScriptFiles(rootDir);

  for (const file of files) {
    await checkFile(file);
  }

  console.log(`Build passed: checked ${files.length} JavaScript files.`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
