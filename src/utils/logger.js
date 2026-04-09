/**
 * Chalk-based colored logging utility
 * Respects NO_COLOR environment variable
 */

import chalk from 'chalk';

const noColor = process.env.NO_COLOR !== undefined;

const colorize = (fn, text) => (noColor ? text : fn(text));

export const logger = {
  info: (msg) => console.log(colorize(chalk.cyan, `ℹ  ${msg}`)),
  success: (msg) => console.log(colorize(chalk.green, `✔  ${msg}`)),
  warn: (msg) => console.log(colorize(chalk.yellow, `⚠  ${msg}`)),
  error: (msg) => console.error(colorize(chalk.red, `✖  ${msg}`)),
  dim: (msg) => console.log(colorize(chalk.dim, `   ${msg}`)),
  bold: (msg) => console.log(colorize(chalk.bold, msg)),
  
  critical: (msg) => console.log(colorize(chalk.bgRed.white.bold, ` CRITICAL `) + ` ${msg}`),
  high: (msg) => console.log(colorize(chalk.bgYellow.black.bold, ` HIGH `) + ` ${msg}`),
  
  blank: () => console.log(''),
};

export default logger;
