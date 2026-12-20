// Original outlines, drawn on a 100-unit cap with room for the twin descenders.
const letters = `    <path d="M1 68h25c.9 9 7 13 18 13 9 0 14-3 14-9 0-5-4-7-13-9l-15-3C12 56 3 47 3 31 3 12 19-1 43-1c25 0 40 12 41 33H59c-1-8-7-12-17-12-9 0-13 3-13 8 0 4 3 7 12 9l15 3c19 4 29 13 29 29 0 20-16 33-42 33C17 102 2 90 1 68Z"/>
    <path d="M93 27h25v73H93Z"/>
    <path id="p" fill-rule="evenodd" d="M128 27h24v10c5-8 12-12 22-12 19 0 32 15 32 38 0 24-13 39-32 39-10 0-17-4-21-10v32h-25Zm39 20c-9 0-15 6-15 17 0 10 6 17 15 17s14-7 14-17c0-11-5-17-14-17Z"/>
    <use href="#p" x="85"/>
    <path fill-rule="evenodd" d="M372 70h-51c1 9 7 14 15 14 7 0 11-2 13-7h23c-3 15-17 25-37 25-24 0-39-15-39-38s16-39 39-39c24 0 38 16 37 40Zm-51-14h27c0-8-5-13-13-13s-13 5-14 13Z"/>
    <path d="M380 27h24v12c4-10 12-15 25-13v24c-16-3-24 4-24 17v33h-25Z"/>`;

// Center the lettering optically, allowing for the slant and the p descenders.
export function wordmark({ ink, dot = ink, scale = 1.13, tilt = -8, center = 161 }) {
  const x = (720 - scale * (215 + Math.tan(Math.PI * tilt / 180) * 56)).toFixed(2);
  const y = (center - scale * 56).toFixed(2);

  return `  <g fill="${ink}" transform="translate(${x} ${y}) scale(${scale}) skewX(${tilt})">
${letters}
    <circle fill="${dot}" cx="105.5" cy="7" r="13.5"/>
  </g>`;
}
