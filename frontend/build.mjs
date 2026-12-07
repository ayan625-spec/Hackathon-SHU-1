import {copyFile, mkdir, readFile, writeFile} from "node:fs/promises";

const source = new URL("./static/", import.meta.url);
const output = new URL("../.vercel-static/", import.meta.url);
const assets = new URL("assets/", output);
const configured = process.env.DEVFLOW_PUBLIC_API_ORIGIN || "";
const api = URL.parse(configured);

if (!api || api.protocol !== "https:" || api.origin !== configured ||
    !/^[A-Za-z0-9.-]+(?::[0-9]+)?$/.test(api.host)) {
  throw new Error("Set DEVFLOW_PUBLIC_API_ORIGIN to the backend HTTPS origin without a path or trailing slash.");
}

await mkdir(assets, {recursive:true});
await Promise.all(["console.css", "console.js", "icons.svg", "mark.svg"].map(name =>
  copyFile(new URL(name, source), new URL(name, assets))));
await writeFile(new URL("deployment-config.js", assets),
  "globalThis.DEVFLOW_API_ORIGIN = " + JSON.stringify(api.origin) + ";\n");
const page = await readFile(new URL("index.html", source), "utf8");
await writeFile(new URL("index.html", output), page.replace("<!-- deployment configuration -->", [
  '<meta http-equiv="Content-Security-Policy" content="connect-src \'self\' ' + api.origin + '">',
  '<script src="/assets/deployment-config.js" defer></script>',
].join("\n  ")));
