
pipeline {
    agent any

    parameters {
        choice(name: 'PIPELINE_MODE', choices: ['deploy', 'scan'], description: 'Run deployment or an API-submitted scan')
        choice(name: 'SCAN_TARGET_TYPE', choices: ['website', 'repository'], description: 'Target type for scan mode')
        string(name: 'SCAN_ID', defaultValue: '', description: 'Backend-owned scan UUID')
        string(name: 'SCAN_TARGET', defaultValue: '', description: 'Validated website or repository URL from the API')
        string(name: 'WAZUH_MANAGER_SERVER', defaultValue: '', description: 'Optional private Wazuh Manager address')
    }

    environment {
        TARGET_URL = "${params.SCAN_TARGET}"
        REPO_URL = "${params.SCAN_TARGET}"
    }

    stages {

        stage('SonarQube Analysis') {
            when {
                expression { params.PIPELINE_MODE == 'deploy' }
            }
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'FAILURE') {
                    script {
                        def scannerHome = tool 'Sonar-Server'

                        withSonarQubeEnv('SonarQube') {
                            sh "${scannerHome}/bin/sonar-scanner"
                        }
                    }
                }
            }
        }

        stage('Deploy Wazuh Log Agent') {
            when {
                expression {
                    params.PIPELINE_MODE == 'deploy' &&
                    params.WAZUH_MANAGER_SERVER?.trim()
                }
            }
            steps {
                sh '''
                    set -e

                    docker build -t intellisecops-wazuh-agent:4.14.10 ./deploy/wazuh

                    docker stop intellisecops-wazuh-agent || true
                    docker rm intellisecops-wazuh-agent || true

                    docker run -d \
                        --name intellisecops-wazuh-agent \
                        --restart unless-stopped \
                        -e WAZUH_MANAGER_SERVER="$WAZUH_MANAGER_SERVER" \
                        -v intellisecops-logs:/var/log/intellisecops:ro \
                        intellisecops-wazuh-agent:4.14.10
                '''
            }
        }

        stage('Start User Scan') {
            when {
                expression { params.PIPELINE_MODE == 'scan' }
            }
            steps {
                sh '''
                    set +x

                    python3 -c 'import os,re,sys; from urllib.parse import urlsplit; kind=os.environ.get("SCAN_TARGET_TYPE",""); target=os.environ.get("TARGET_URL" if kind=="website" else "REPO_URL",""); parsed=urlsplit(target); scheme=parsed.scheme.lower(); port=parsed.port; common=bool(target) and not any(char.isspace() for char in target) and parsed.username is None and parsed.password is None; website=kind=="website" and common and scheme in {"http","https"} and parsed.hostname is not None and not parsed.fragment and port in {None,80 if scheme=="http" else 443}; repository=kind=="repository" and common and scheme=="https" and parsed.hostname=="github.com" and port in {None,443} and not parsed.query and not parsed.fragment and re.fullmatch(r"/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+(?:\\.git)?/?",parsed.path) is not None; sys.exit(0 if website or repository else 1)' || {
                        echo "Invalid scan target: use an HTTP/HTTPS website URL or an HTTPS github.com owner/repository URL."
                        exit 1
                    }
                '''

                withCredentials([
                    string(credentialsId: 'SCAN_PIPELINE_TOKEN', variable: 'SCAN_PIPELINE_TOKEN'),
                    string(credentialsId: 'SCAN_API_BASE_URL', variable: 'SCAN_API_BASE_URL')
                ]) {
                    sh '''
                        set +x

                        BASE="$(printf '%s' "$SCAN_API_BASE_URL" | tr -d '[:space:]' | sed 's#/*$##')"
                        case "$BASE" in
                            http://*|https://*) ;;
                            *)
                                echo "Invalid SCAN_API_BASE_URL: must start with http:// or https://." >&2
                                exit 1
                                ;;
                        esac

                        CALLBACK_BODY=$(python3 -c 'import json,os; print(json.dumps({"status":"running","target_type":os.environ["SCAN_TARGET_TYPE"],"target":os.environ["SCAN_TARGET"]}))')

                        if ! curl -g --fail --silent --show-error \
                            --output /dev/null \
                            -X POST "$BASE/api/scans/$SCAN_ID/pipeline-result/" \
                            -H "X-Scan-Pipeline-Token: $SCAN_PIPELINE_TOKEN" \
                            -H "Content-Type: application/json" \
                            --data "$CALLBACK_BODY" \
                            2>/dev/null; then
                            echo "Failed to notify Django that the scan has started."
                            exit 1
                        fi
                    '''
                }
            }
        }

        stage('SonarQube Repository Scan') {
            when {
                beforeAgent true
                expression {
                    params.PIPELINE_MODE == 'scan' &&
                    params.SCAN_TARGET_TYPE == 'repository'
                }
            }
            agent {
                label 'isolated-scan-worker'
            }
            options {
                timeout(time: 30, unit: 'MINUTES')
            }
            steps {
                script {
                    def scannerHome = tool 'Sonar-Server'

                    dir('submitted-source') {
                        deleteDir()

                        sh 'git clone --depth 1 --single-branch -- "$REPO_URL" .'

                        def projectDirectory = pwd()

                        withEnv([
                            "SONAR_PROJECT_KEY=IntelliSecOps-${params.SCAN_ID}",
                            "SONAR_PROJECT_DIRECTORY=${projectDirectory}"
                        ]) {
                            withSonarQubeEnv('SonarQube') {
                                withCredentials([
                                    string(credentialsId: 'SONAR_TOKEN', variable: 'SONAR_TOKEN')
                                ]) {
                                    sh """
                                        "${scannerHome}/bin/sonar-scanner" \
                                          -Dsonar.projectKey="\$SONAR_PROJECT_KEY" \
                                          -Dsonar.projectName="\$SONAR_PROJECT_KEY" \
                                          -Dsonar.sources=. \
                                          -Dsonar.scm.disabled=true
                                    """

                                    withEnv(['SONAR_API_ALLOW_INSECURE=true']) {
                                        sh 'python3 "$WORKSPACE/scripts/sonar_issues_report.py" > "$WORKSPACE/scan-result.json"'
                                    }
                                }
                            }
                        }
                    }

                    stash name: 'intellisecops-sonar-report',
                        includes: 'scan-result.json'
                }
            }
        }

        stage('OWASP ZAP Scan') {
            when {
                beforeAgent true
                expression {
                    params.PIPELINE_MODE == 'scan'
                }
            }
            agent {
                label 'isolated-scan-worker'
            }
            options {
                timeout(time: 30, unit: 'MINUTES')
            }
            steps {
                script {
                    def zapTargetUrl
                    if (params.SCAN_TARGET_TYPE == 'website') {
                        zapTargetUrl = params.SCAN_TARGET
                    } else {
                        zapTargetUrl = env.ZAP_REPOSITORY_TARGET_URL
                    }

                    if (!zapTargetUrl?.trim()) {
                        echo 'Skipping OWASP ZAP Scan: no ZAP_REPOSITORY_TARGET_URL is configured for this repository scan.'
                    } else {
                        withEnv(["ZAP_TARGET_URL=${zapTargetUrl}"]) {
                            sh '''
                                set -e

                                python3 -c '
import os
import sys
from urllib.parse import urlsplit

target = os.environ.get("ZAP_TARGET_URL", "")
valid = False
try:
    parsed = urlsplit(target)
    port = parsed.port
    valid = (
        bool(target)
        and not any(char.isspace() for char in target)
        and parsed.scheme.lower() in {"http", "https"}
        and parsed.hostname is not None
        and parsed.username is None
        and parsed.password is None
        and not parsed.fragment
        and port in {None, 80 if parsed.scheme.lower() == "http" else 443}
    )
except ValueError:
    pass

sys.exit(0 if valid else 1)
' || {
                                    echo "Invalid ZAP target URL: use an HTTP/HTTPS URL without credentials or a fragment."
                                    exit 1
                                }

                                echo "Preparing ZAP reports directory..."
                                mkdir -p zap-reports
                                chmod 777 zap-reports

                                echo "Starting OWASP ZAP Baseline scan (limited crawl and passive rules)..."

                                set +e
                                docker run --rm \
                                    -u root \
                                    -v "$(pwd)/zap-reports:/zap/wrk" \
                                    ghcr.io/zaproxy/zaproxy:stable \
                                    zap-baseline.py \
                                    -t "$ZAP_TARGET_URL" \
                                    -r report.html \
                                    -J report.json
                                zap_status=$?
                                set -e

                                if [ "$zap_status" -gt 2 ]; then
                                    echo "ZAP failed to complete (exit code $zap_status)."
                                    exit 1
                                fi
                                if [ ! -s zap-reports/report.json ]; then
                                    echo "ZAP did not produce a non-empty JSON report."
                                    exit 1
                                fi

                                docker run --rm -u root -v "$PWD/zap-reports:/zap/wrk" --entrypoint chown ghcr.io/zaproxy/zaproxy:stable -R "$(id -u):$(id -g)" /zap/wrk
                                echo "ZAP Baseline report generated (exit code $zap_status)."

                                ls -lah zap-reports
                            '''

                            if (params.SCAN_TARGET_TYPE == 'website') {
                                stash name: 'intellisecops-zap-report',
                                    includes: 'zap-reports/report.json'
                            } else {
                                archiveArtifacts artifacts: 'zap-reports/*',
                                    allowEmptyArchive: false
                            }
                        }
                    }
                }
            }
        }

        stage('Send User Scan Report to Django') {
            when {
                beforeAgent true
                expression {
                    params.PIPELINE_MODE == 'scan'
                }
            }
            agent {
                label 'isolated-scan-worker'
            }
            steps {
                script {
                    if (params.SCAN_TARGET_TYPE == 'website') {
                        unstash 'intellisecops-zap-report'

                        sh '''
                            python3 -c 'import json,os,sys; json.dump({"status":"completed","scan_type":"ZAP","target_type":os.environ["SCAN_TARGET_TYPE"],"target":os.environ["SCAN_TARGET"],"report":json.load(sys.stdin)},sys.stdout)' \
                                < zap-reports/report.json > scan-result.json
                        '''
                    } else {
                        unstash 'intellisecops-sonar-report'
                    }
                }

                withCredentials([
                    string(credentialsId: 'SCAN_PIPELINE_TOKEN', variable: 'SCAN_PIPELINE_TOKEN'),
                    string(credentialsId: 'SCAN_API_BASE_URL', variable: 'SCAN_API_BASE_URL')
                ]) {
                    sh '''
                        set +x

                        BASE="$(printf '%s' "$SCAN_API_BASE_URL" | tr -d '[:space:]' | sed 's#/*$##')"
                        case "$BASE" in
                            http://*|https://*) ;;
                            *)
                                echo "Invalid SCAN_API_BASE_URL: must start with http:// or https://." >&2
                                exit 1
                                ;;
                        esac

                        if ! HTTP_STATUS=$(curl -g -s -o django_scan_response.json -w "%{http_code}" -X POST \
                            "$BASE/api/scans/$SCAN_ID/pipeline-result/" \
                            --connect-timeout 10 \
                            --max-time 300 \
                            --retry 2 \
                            --retry-delay 5 \
                            -H "X-Scan-Pipeline-Token: $SCAN_PIPELINE_TOKEN" \
                            -H "Content-Type: application/json" \
                            --data-binary @scan-result.json \
                            2>/dev/null); then
                            echo "Failed to send the scan report to Django."
                            exit 1
                        fi

                        if [ "$HTTP_STATUS" -lt 200 ] || [ "$HTTP_STATUS" -ge 300 ]; then
                            echo "Django rejected the scan result (HTTP $HTTP_STATUS)."
                            exit 1
                        fi

                        echo "Scan report sent successfully."
                    '''
                }
            }
        }

        stage('Archive Reports') {
            when {
                expression { params.PIPELINE_MODE == 'scan' }
            }
            steps {
                echo 'Archiving scan reports...'

                archiveArtifacts artifacts: 'zap-reports/*,scan-result.json',
                    allowEmptyArchive: true

                echo 'Reports archived successfully!'
            }
        }

        stage('Deploy Compose Stack') {
            when {
                expression {
                    params.PIPELINE_MODE == 'deploy' &&
                    (
                        env.BRANCH_NAME == 'main' ||
                        env.GIT_BRANCH == 'main' ||
                        env.GIT_BRANCH == 'origin/main' ||
                        env.GIT_BRANCH == 'refs/remotes/origin/main'
                    )
                }
            }
            options {
                timeout(time: 30, unit: 'MINUTES')
            }
            steps {
                sshagent(credentials: ['app-server-ssh']) {
                    sh '''
                        set -e
                        ssh -o StrictHostKeyChecking=accept-new ubuntu@3.105.37.137 \
                            'cd /home/ubuntu/Nexux-Technologies- && git pull --ff-only origin main && docker compose build backend frontend && docker compose up -d --no-deps --force-recreate backend frontend && docker image prune -f'
                    '''
                }
            }
        }
    }

    post {
        failure {
            script {
                if (params.PIPELINE_MODE == 'scan' && params.SCAN_ID) {
                    withCredentials([
                        string(credentialsId: 'SCAN_PIPELINE_TOKEN', variable: 'SCAN_PIPELINE_TOKEN'),
                        string(credentialsId: 'SCAN_API_BASE_URL', variable: 'SCAN_API_BASE_URL')
                    ]) {
                        sh '''
                            set +x
                            BASE="$(printf '%s' "$SCAN_API_BASE_URL" | tr -d '[:space:]' | sed 's#/*$##')"
                            case "$BASE" in
                                http://*|https://*) ;;
                                *)
                                    echo "Invalid SCAN_API_BASE_URL: must start with http:// or https://." >&2
                                    exit 1
                                    ;;
                            esac

                            CALLBACK_BODY=$(python3 -c 'import json,os; print(json.dumps({"status":"failed","error":"The isolated scanner pipeline failed. Check the restricted Jenkins build log.","target_type":os.environ.get("SCAN_TARGET_TYPE",""),"target":os.environ.get("SCAN_TARGET","")}))')

                            curl -g --silent --show-error --output /dev/null \
                                -X POST "$BASE/api/scans/$SCAN_ID/pipeline-result/" \
                                -H "X-Scan-Pipeline-Token: $SCAN_PIPELINE_TOKEN" \
                                -H "Content-Type: application/json" \
                                --data "$CALLBACK_BODY" \
                                2>/dev/null \
                                || true
                        '''
                    }
                }

                echo 'PIPELINE FAILED! Check Jenkins console output.'
            }
        }

        success {
            echo '======================================'
            echo 'PIPELINE COMPLETED SUCCESSFULLY!'
            echo '======================================'

            script {
                try {
                    slackSend(
                        tokenCredentialId: 'slack-token',
                        channel: '#all-pipeline-notifier',
                        color: 'good',
                        message: "IntelliSecOps Pipeline SUCCESS - Build #${env.BUILD_NUMBER} - ${env.BUILD_URL}"
                    )
                } catch (Throwable err) {
                    echo "Slack notification skipped: ${err.getMessage()}"
                }
            }
        }
    }
}
