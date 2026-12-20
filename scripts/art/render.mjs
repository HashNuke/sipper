#!/usr/bin/env node
// From the repository root, render the README banner or an offline gallery.
//   node scripts/art/render.mjs relay > docs/assets/sipper.svg
//   node scripts/art/render.mjs compare > /tmp/sipper-art.html
// Use "studies" for the first illustrated set. Each design also works by name.

const designs = ["loop", "relay", "dial"];
const studies = ["hotline", "switchboard", "rotary"];
const choice = process.argv[2] ?? "relay";

async function render(design) {
  const { description, artwork, height = 320 } = await import(`./${design}.mjs`);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 ${height}" width="1440" height="${height}" role="img" aria-labelledby="name">
  <title id="name">Sipper</title>
  <desc>${description}</desc>
${artwork}
</svg>
`;
}

if (designs.includes(choice) || studies.includes(choice)) {
  process.stdout.write(await render(choice));
} else if (choice === "compare" || choice === "studies") {
  // Embed each SVG in its own document so its internal references stay local.
  console.log(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sipper artwork</title>
<style>
  body { max-width: 860px; margin: auto; padding: 2rem 1rem; background: #0d1117; color: #f0f6fc; font: 16px system-ui, sans-serif }
  @media (prefers-color-scheme: light) { body { background: white; color: #1f2328 } }
  figure { margin: 0 0 2rem }
  figcaption { margin-bottom: .65rem; font-weight: 600; text-transform: capitalize }
  img { display: block; width: 100% }
</style>
<body>`);
  for (const design of choice === "compare" ? designs : studies) {
    const data = Buffer.from(await render(design)).toString("base64");
    console.log(`<figure><figcaption>${design}</figcaption><img alt="Sipper" src="data:image/svg+xml;base64,${data}"></figure>`);
  }
  console.log("</body></html>");
} else {
  console.error(`Usage: node scripts/art/render.mjs [${[...designs, "compare", ...studies, "studies"].join("|")}]`);
  process.exitCode = 1;
}
