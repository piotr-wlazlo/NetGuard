/*
 * Konfiguracja Cucumbera (suita BDD NetGuard). Ścieżki są względne wobec katalogu e2e/,
 * z którego uruchamiamy: npm run bdd  (= cucumber-js --config features/cucumber.mjs).
 *
 *   npm run bdd                          wszystkie scenariusze
 *   npm run bdd -- --tags "@ST-05"       wybrany scenariusz Planu Testów
 *   npm run bdd:dry                      tylko sprawdzenie, czy każdy krok ma definicję
 *
 * Pliki .ts ładuje loader tsx (patrz skrypty w package.json), więc kroki piszemy w TypeScripcie.
 */
export default {
  paths: ['features/**/*.feature'],
  // kolejność ma znaczenie: najpierw World, potem hooki, na końcu definicje kroków
  import: ['features/support/world.ts', 'features/support/hooks.ts', 'features/steps/**/*.ts'],
  language: 'pl',
  format: [
    'progress-bar',
    'summary',
    'html:features/reports/cucumber-report.html',
    'json:features/reports/cucumber-report.json',
    'junit:features/reports/cucumber-junit.xml',
  ],
  formatOptions: { snippetInterface: 'async-await' },
  // jedna współdzielona baza SQLite => scenariusze idą po kolei
  parallel: 0,
}
