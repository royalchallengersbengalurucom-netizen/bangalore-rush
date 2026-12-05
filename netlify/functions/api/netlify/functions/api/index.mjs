import { getStore } from "@netlify/blobs";
import { makeHandler } from "./lib.mjs";

export default makeHandler(getStore);
export const config = { path: "/api/*" };
