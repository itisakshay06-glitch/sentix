// Windows agent. Requires Python 3.11+ on PATH for the Jenkins service account.
pipeline {
    agent any
    options { timestamps(); timeout(time: 15, unit: 'MINUTES') }
    stages {
        stage('Test') {
            steps { bat 'python -m unittest discover -s tests -v' }
        }
        stage('Dry-run heal') {
            // Exercises the full verify -> policy -> apply -> rollback path with no real firewall change.
            steps { bat 'python -m sentix.demo' }
        }
    }
    post {
        always { archiveArtifacts artifacts: 'audit.jsonl', allowEmptyArchive: true }
    }
}
