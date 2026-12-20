import { wordmark } from "./wordmark.mjs";

export const description = "Colorful patch cords connect pairs of sockets on a dark telephone switchboard.";

const columns = [40, 116, 192, 268, 344];
const rows = [46, 122, 198, 274];
const sockets = columns.map(x => `      <use href="#column" x="${x}"/>`).join("\n");
const column = rows.map(y => `      <use href="#socket" y="${y}"/>`).join("\n");

function cord(color, path, plugs) {
  const tips = plugs.map(([x, y]) => `    <use href="#plug" x="${x}" y="${y}"/>`).join("\n");
  return `  <g color="${color}">
    <path d="${path}" fill="none" stroke="#13122b" stroke-width="26"/>
    <path d="${path}" fill="none" stroke="currentColor" stroke-width="14"/>
${tips}
  </g>`;
}

export const artwork = `  <defs>
    <clipPath id="frame"><rect width="1440" height="320" rx="28"/></clipPath>
    <g id="socket">
      <circle r="17" fill="#17172d" stroke="#3b3b56" stroke-width="3"/>
      <circle r="7" fill="#070716"/>
    </g>
    <g id="column">
${column}
    </g>
    <g id="panel">
${sockets}
    </g>
    <g id="plug">
      <circle r="24" fill="#17172d"/>
      <circle r="19" fill="currentColor"/>
      <circle r="10" fill="#17172d"/>
      <circle r="5" fill="#fffdf3"/>
    </g>
  </defs>
  <g clip-path="url(#frame)">
    <rect width="1440" height="320" fill="#17172d"/>
    <use href="#panel"/>
    <use href="#panel" transform="translate(1440) scale(-1 1)"/>
${cord("#a88aff", "M-20 240C65 240 40 122 40 122", [[40, 122]])}
${cord("#fe7b90", "M116 46C116 182 192 221 192 122", [[116, 46], [192, 122]])}
${cord("#ffd464", "M268 46C268 269 116 171 116 364", [[268, 46]])}
${cord("#57e3d2", "M268 198C268 337 344 321 344 122", [[268, 198], [344, 122]])}
${cord("#a88aff", "M1096 46C1096 306 1248 292 1248 46", [[1096, 46], [1248, 46]])}
${cord("#57e3d2", "M1248 198C1248 392 1468 292 1468 171", [[1248, 198]])}
${cord("#fe7b90", "M1324 122C1324 281 1400 267 1400 46", [[1324, 122], [1400, 46]])}
${cord("#ffd464", "M1172 122C1172 336 1115 243 1076 354", [[1172, 122]])}
  </g>
${wordmark({ ink: "#f8f6ff", dot: "#ffd464", scale: 1.18, tilt: 0 })}`;
