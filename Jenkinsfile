// Windows agent. Requires Python 3.11+ on the PATH of the Jenkins service account.
// The service runs as SYSTEM and cannot see packages installed for a normal user, so the pipeline builds
// its own virtual environment (kept between builds) from requirements.txt.
pipeline {
    agent any
    options { timestamps(); timeout(time: 30, unit: 'MINUTES') }
    stages {
        stage('Environment') {
            steps {
                bat 'if not exist .venv ( python -m venv .venv )'
                bat '.venv\\Scripts\\python -m pip install --quiet --disable-pip-version-check -r requirements.txt'
                bat '.venv\\Scripts\\python -c "from sentix import pqc; print(\'PQ backend:\', pqc.BACKEND, pqc.available_backends())"'
            }
        }
        stage('Test') {
            steps { bat '.venv\\Scripts\\python -m unittest discover -s tests' }
        }
        stage('Dry-run heal') {
            // Exercises verify -> policy -> apply -> rollback with no real firewall change.
            steps { bat '.venv\\Scripts\\python -m sentix.demo' }
        }
        stage('Benchmark') {
            steps { bat '.venv\\Scripts\\python -m sentix.bench.run' }
        }
    }
    post {
        always { archiveArtifacts artifacts: 'audit.jsonl,results/*.json', allowEmptyArchive: true }
    }
}
