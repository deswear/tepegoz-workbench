"use strict";

const fs = require("fs");
const path = require("path");

const UI_DIR = path.join(__dirname, "ui");
const UI_PART_FILES = Object.freeze([
  "workbench.css",
  "workbench.body.html",
  "01-shell-and-osint.js",
  "02-aidd-core.js",
  "03-aidd-ledger-advisory.js",
  "04-universal-docs-guided.js",
]);

function readUiPart(filename) {
  return fs
    .readFileSync(path.join(UI_DIR, filename), "utf8")
    .replace(/\r\n/g, "\n")
    .replace(/\n$/, "");
}

function buildWorkbenchHtml() {
  const css = readUiPart("workbench.css");
  const body = readUiPart("workbench.body.html");
  const scripts = [
    readUiPart("01-shell-and-osint.js"),
    readUiPart("02-aidd-core.js"),
    readUiPart("03-aidd-ledger-advisory.js"),
    readUiPart("04-universal-docs-guided.js"),
  ].join("\n");

  return [
    "<!DOCTYPE html>",
    '<html lang="tr" data-tepegoz-surface="all">',
    "<head>",
    '  <meta charset="UTF-8" />',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    '  <meta name="description" content="TEPEGÖZ v7 — Yerel öncelikli Kurumsal Uyum (5549 S.K. / MASAK / FATF) ve Dijital İz (OSINT) İstihbarat Platformu" />',
    '  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 24 24\' fill=\'none\' stroke=\'%2338bdf8\' stroke-width=\'2\' stroke-linecap=\'round\' stroke-linejoin=\'round\'%3E%3Cpath d=\'M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12Z\'/%3E%3Ccircle cx=\'12\' cy=\'12\' r=\'3.2\'/%3E%3Ccircle cx=\'12\' cy=\'12\' r=\'1.2\' fill=\'%2338bdf8\' stroke=\'none\'/%3E%3C/svg%3E" />',
    "  <title>TEPEGÖZ SUPREME v3 — Universal Truth Workbench</title>",
    "  <style>",
    css,
    "  </style>",
    "</head>",
    body,
    "  <script>",
    "    (function initTepegozSupreme() {",
    scripts,
    "    })();",
    "  </script>",
    "</body>",
    "</html>",
  ].join("\n") + "\n";
}

const TEPEGOZ_WORKBENCH_HTML = buildWorkbenchHtml();

const TEPEGOZ_KYC_HTML = TEPEGOZ_WORKBENCH_HTML.replace(
  'data-tepegoz-surface="all"',
  'data-tepegoz-surface="kyc"'
);

const TEPEGOZ_OSINT_HTML = TEPEGOZ_WORKBENCH_HTML.replace(
  'data-tepegoz-surface="all"',
  'data-tepegoz-surface="osint"'
);

const TEPEGOZ_KYC_STANDALONE_HTML = TEPEGOZ_WORKBENCH_HTML
  .replace('data-tepegoz-surface="all"', 'data-tepegoz-surface="kyc" data-tepegoz-isolated="1"')
  .replace("<title>TEPEGÖZ SUPREME v3 — Universal Truth Workbench</title>", "<title>TEPEGÖZ — Kurumsal Uyum</title>")
  .replace("<span>TEPEGÖZ</span>", "<span>TEPEGÖZ · Kurumsal Uyum</span>");

const TEPEGOZ_OSINT_STANDALONE_HTML = TEPEGOZ_WORKBENCH_HTML
  .replace('data-tepegoz-surface="all"', 'data-tepegoz-surface="osint" data-tepegoz-isolated="1"')
  .replace("<title>TEPEGÖZ SUPREME v3 — Universal Truth Workbench</title>", "<title>TEPEGÖZ — Dijital İz</title>")
  .replace("<span>TEPEGÖZ</span>", "<span>TEPEGÖZ · Dijital İz</span>");

module.exports = {
  UI_DIR,
  UI_PART_FILES,
  buildWorkbenchHtml,
  TEPEGOZ_WORKBENCH_HTML,
  TEPEGOZ_KYC_HTML,
  TEPEGOZ_OSINT_HTML,
  TEPEGOZ_KYC_STANDALONE_HTML,
  TEPEGOZ_OSINT_STANDALONE_HTML,
};
