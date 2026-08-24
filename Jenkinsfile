pipeline {
    agent any

    environment {
        DOCKER_REGISTRY = credentials('SENTINEL_DOCKER_REGISTRY')
        IMAGE_TAG = "${BUILD_NUMBER}"
        PYTHONUNBUFFERED = '1'
    }

    stages {
        stage('Validate Source') {
            steps {
                sh 'python3 -m compileall -q sentinel-ng-core/app sentinel-ng-core/tests'
                sh 'node --check sentinel-ng/main.js'
                sh 'node --check sentinel-ng/admin.js'
                dir('sentinel-ng-go') {
                    sh 'gofmt -d .'
                    sh 'go test ./...'
                }
            }
        }

        stage('Backend Tests') {
            steps {
                dir('sentinel-ng-core') {
                    sh '''
                        python3 -m venv .ci-venv
                        . .ci-venv/bin/activate
                        pip install -r requirements.txt
                        ENV=test DATABASE_URL=sqlite:///test.db REDIS_URL=redis://localhost:6379/0 SENTINEL_API_KEY=test-only-key python -m pytest tests/ -v --tb=short
                    '''
                }
            }
        }

        stage('Frontend Build') {
            steps {
                dir('sentinel-ng') {
                    sh 'npm ci'
                    sh 'npm run build'
                }
            }
        }

        stage('Build Images') {
            steps {
                sh "docker build -t ${DOCKER_REGISTRY}/backend:${IMAGE_TAG} sentinel-ng-core"
                sh "docker build -t ${DOCKER_REGISTRY}/go-ingestion:${IMAGE_TAG} sentinel-ng-go"
                sh "docker build -t ${DOCKER_REGISTRY}/frontend:${IMAGE_TAG} sentinel-ng"
                sh "docker build -t ${DOCKER_REGISTRY}/gateway:${IMAGE_TAG} -f gateway/Dockerfile ."
            }
        }

        stage('Image Scan') {
            steps {
                sh "trivy image --exit-code 1 --severity HIGH,CRITICAL ${DOCKER_REGISTRY}/backend:${IMAGE_TAG}"
                sh "trivy image --exit-code 1 --severity HIGH,CRITICAL ${DOCKER_REGISTRY}/go-ingestion:${IMAGE_TAG}"
                sh "trivy image --exit-code 1 --severity HIGH,CRITICAL ${DOCKER_REGISTRY}/frontend:${IMAGE_TAG}"
                sh "trivy image --exit-code 1 --severity HIGH,CRITICAL ${DOCKER_REGISTRY}/gateway:${IMAGE_TAG}"
            }
        }

        stage('Publish Images') {
            when { branch 'master' }
            steps {
                sh "docker push ${DOCKER_REGISTRY}/backend:${IMAGE_TAG}"
                sh "docker push ${DOCKER_REGISTRY}/go-ingestion:${IMAGE_TAG}"
                sh "docker push ${DOCKER_REGISTRY}/frontend:${IMAGE_TAG}"
                sh "docker push ${DOCKER_REGISTRY}/gateway:${IMAGE_TAG}"
            }
        }
    }

    post {
        always {
            sh 'rm -rf sentinel-ng-core/.ci-venv'
        }
    }
}
