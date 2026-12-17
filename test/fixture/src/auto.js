// Calls an auto-imported function: there is no import line for template
export function greet(user) {
  return template('hello <%= user %>')({ user });
}
