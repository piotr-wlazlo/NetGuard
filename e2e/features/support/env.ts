import { join, resolve } from 'node:path'

/*
 * Zmienne środowiskowe suity BDD. Ten moduł MUSI wykonać się przed importem stack/servers.ts,
 * bo tam port API jest odczytywany w chwili importu. Dlatego stack-runner.ts importuje go jako pierwszy.
 *
 * Suita BDD ma własny port i własny plik bazy, więc może działać równolegle z testami Playwrighta (8101).
 */
const e2eDir = resolve(import.meta.dirname, '..', '..')

process.env.E2E_API_PORT = process.env.BDD_API_PORT ?? '8111'
process.env.E2E_DB = process.env.BDD_DB ?? join(e2eDir, '.tmp', 'bdd.db')
