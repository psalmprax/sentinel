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
                sh 'for f in sentinel-ng/console/*.js sentinel-ng/console/views/*.js sentinel-ng/shared/*.js; do node --check "$f"; done'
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

        stage('PostgreSQL, Redis and JetStream Tests') {
            // Production runs on PostgreSQL with Redis and NATS JetStream. SQLite hides foreign-key,
            // locking and concurrency behaviour (the per-customer advisory lock only exists on PostgreSQL),
            // so the core suite and the migrations also run against the real services.
            steps {
                sh """
                    docker network create sentinel-ci-${BUILD_NUMBER} || true
                    docker run -d --rm --name pg-${BUILD_NUMBER} --network sentinel-ci-${BUILD_NUMBER} \
                        -e POSTGRES_USER=ci -e POSTGRES_PASSWORD=ci -e POSTGRES_DB=sentinel postgres:16-alpine
                    docker run -d --rm --name redis-${BUILD_NUMBER} --network sentinel-ci-${BUILD_NUMBER} redis:7-alpine
                    sleep 8
                    docker build -t sentinel-core-ci:${BUILD_NUMBER} sentinel-ng-core
                    docker run --rm --network sentinel-ci-${BUILD_NUMBER} \
                        -e DATABASE_URL=postgresql://ci:ci@pg-${BUILD_NUMBER}:5432/sentinel \
                        -e TEST_REDIS_URL=redis://redis-${BUILD_NUMBER}:6379/15 \
                        -e ENV=test -e SENTINEL_API_KEY=test-only-key \
                        sentinel-core-ci:${BUILD_NUMBER} \
                        sh -c "alembic upgrade head && alembic check && python -m pytest tests/ -q --tb=short"
                """
            }
            post {
                always {
                    sh "docker rm -f pg-${BUILD_NUMBER} redis-${BUILD_NUMBER} || true; docker network rm sentinel-ci-${BUILD_NUMBER} || true"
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
