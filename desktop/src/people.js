// Each person's own folder for the host. The central server binds a computer's ID, which is
// in the host's settings, to one person, so people who share a computer account can't share it.

"use strict";

const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

/** ``person`` never changes for somebody, unlike an email address. */
function folderOf(folder, person) {
  return path.join(folder, "people", createHash("sha256").update(person).digest("hex").slice(0, 32));
}

function allFolders(folder) {
  const people = path.join(folder, "people");
  try {
    return fs.readdirSync(people).map((name) => path.join(people, name));
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
}

/** Whether a host of this folder may still run, such as after the app was killed. */
function mayHaveHost(personFolder) {
  const daemons = path.join(personFolder, "data", "daemons");
  let names;
  try {
    names = fs.readdirSync(daemons);
  } catch {
    return false;
  }
  return names.some((name) => {
    try {
      const { pid } = JSON.parse(fs.readFileSync(path.join(daemons, name), "utf8"));
      process.kill(pid, 0); // Only asks whether it exists.
      return true;
    } catch (error) {
      return error.code === "EPERM";
    }
  });
}

module.exports = { allFolders, folderOf, mayHaveHost };
