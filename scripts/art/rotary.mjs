import { wordmark } from "./wordmark.mjs";

export const description = "Two oversized rotary telephone dials on either side of the Sipper wordmark.";

// Leave a two-position gap in the circle of finger holes for the stop.
const holes = Array.from({ length: 10 }, (_, n) =>
  `      <use href="#hole" transform="rotate(${n * 30 - 34}) translate(0 -144)"/>`
).join("\n");

export const artwork = `  <defs>
    <clipPath id="frame"><rect width="1440" height="320" rx="28"/></clipPath>
    <g id="hole">
      <circle r="30" fill="#ffffdf"/>
      <circle cy="-3" r="30" fill="#0c1a68"/>
      <circle cy="1" r="26" fill="#2842bf"/>
      <path d="M0-42v-11" stroke="#fff9df" stroke-width="4" stroke-linecap="round"/>
    </g>
    <g id="dial">
      <circle r="218" fill="#142587"/>
      <circle r="207" fill="#2744c3" stroke="#5471ee" stroke-width="4"/>
      <circle r="182" fill="#0b1c6b"/>
      <circle cy="-5" r="180" fill="#babffb"/>
      <circle cy="-5" r="175" fill="#f3edc6"/>
      <circle r="103" fill="#0c1a68"/>
      <circle r="96" fill="#2642c9" stroke="#8ba1ff" stroke-width="3"/>
      <circle r="79" fill="#fff9df"/>
      <circle r="68" fill="none" stroke="#f95b43" stroke-width="2.5"/>
      <path fill="#f95b43" d="M-50 13C-50-11-31-22 0-22S50-11 50 13Q50 20 43 20H29Q23 20 23 14L21 6C20-4-20-4-21 6L-23 14Q-23 20-29 20H-43Q-50 20-50 13Z"/>
${holes}
      <path d="M-209-52L-112-28L-124 0L-217-17Z" fill="#0b1c6b"/>
      <path d="M-213-60L-108-34L-121-11L-217-29Z" fill="#f95b43"/>
      <path d="M-209-53L-121-31" fill="none" stroke="#ffa97c" stroke-width="5"/>
    </g>
  </defs>
  <g clip-path="url(#frame)">
    <rect width="1440" height="320" fill="#243fc6"/>
    <use href="#dial" transform="translate(143 156) rotate(-17)"/>
    <use href="#dial" transform="translate(1297 164) rotate(23)"/>
  </g>
${wordmark({ ink: "#fff9df", dot: "#ff7853", tilt: -12, scale: 1.24 })}`;
