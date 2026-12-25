import fs from "fs";
import path from "path";
import { exec } from "child_process";

export async function getUser(req: any, db: any) {
  const id = req.query.id;
  return db.query(`SELECT * FROM users WHERE id = ${id}`);
}

export function runHost(req: any) {
  return exec(`ping -c 1 ${req.query.host}`);
}

export function readUserFile(req: any) {
  return fs.readFileSync(path.join("/data", req.params.file));
}

export function evalExpr(req: any) {
  return eval(req.body.expr);
}

// Commented sink should never fire:
// eval(req.query.ignored)
export function safeHealth() {
  return { ok: true };
}
