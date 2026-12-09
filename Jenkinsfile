library 'magic-butler-catalogue'
def PROJECT_NAME = 'agent-plugins'
def DEFAULT_BRANCH = 'main'
def BUILD_SLUG = slugify(env.BUILD_TAG)

// Each adapter folder whose tests skip themselves unless its SDK is installed
// in that folder's .venv (see the Makefile).
def SDK_DIRS = ['langchain', 'openai-agents', 'claude-agent-sdk/python', 'strands']

pipeline {
  agent {
    node {
      label 'ec2-fleet-oss'
      customWorkspace("/tmp/workspace/${BUILD_SLUG}")
    }
  }

  tools {
    // The .ts tests need Node 22.18+ (type stripping).
    nodejs 'NodeJS 24'
  }

  options {
    timeout time: 30, unit: 'MINUTES'
    timestamps()
    ansiColor 'xterm'
    disableConcurrentBuilds(abortPrevious: env.BRANCH_NAME != DEFAULT_BRANCH)
    buildDiscarder(
      logRotator(
        numToKeepStr: env.BRANCH_NAME == DEFAULT_BRANCH ? '30' : '5',
        artifactNumToKeepStr: env.BRANCH_NAME == DEFAULT_BRANCH ? '30' : '5'
      )
    )
  }

  environment {
    PYTHON = 'python3'
    NODE = 'node'
    // Python for the SDK venvs; their pyproject.toml files require 3.10+.
    SDK_PYTHON = '3.12'
    // Keep uv's downloads in the workspace so post cleanup removes them.
    UV_CACHE_DIR = "${env.WORKSPACE}/.ci/uv-cache"
    UV_PYTHON_INSTALL_DIR = "${env.WORKSPACE}/.ci/python"
    PIP_DISABLE_PIP_VERSION_CHECK = '1'
    PYTHONDONTWRITEBYTECODE = '1'
  }

  post {
    always {
      script {
        jiraSendBuildInfo site: 'logdna.atlassian.net'
        sh "rm -rf .ci ${SDK_DIRS.collect { "'${it}/.venv'" }.join(' ')}"
      }
    }
  }

  stages {
    stage('Check CI run conditions') {
      when {
        beforeAgent true
        not {
          anyOf {
            branch DEFAULT_BRANCH
            changeRequest()
            triggeredBy cause: "UserIdCause"
          }
        }
      }

      steps {
        script {
          currentBuild.result = 'ABORTED'
          error("Aborting the build due to no open PR")
        }
      }
    }

    stage('Setup') {
      steps {
        sh '''
          set -eu
          "$PYTHON" -c 'import sys; print("python", sys.version.split()[0]); sys.exit(0 if sys.version_info >= (3, 9) else "Python 3.9+ is required")'
          "$NODE" -e 'const [a, b] = process.versions.node.split(".").map(Number); console.log("node", process.versions.node); if (a < 22 || (a === 22 && b < 18)) { console.error("Node 22.18+ is required"); process.exit(1); }'
        '''

        // The SDKs need Python 3.10+, newer than the agent's python3, so uv
        // fetches one for their venvs. The rest of `make test` keeps the agent's
        // python3, which also covers the repo's 3.9 minimum.
        sh '''
          set -eu
          rm -rf .ci
          "$PYTHON" -m venv .ci/uv
          .ci/uv/bin/python -m pip install --quiet uv
          .ci/uv/bin/uv python install "$SDK_PYTHON"
        '''

        // Install the SDKs so `make test` runs their tests instead of skipping them.
        script {
          SDK_DIRS.each { dir ->
            sh """
              set -eu
              rm -rf '${dir}/.venv'
              .ci/uv/bin/uv venv --quiet --python "\$SDK_PYTHON" '${dir}/.venv'
              .ci/uv/bin/uv pip install --quiet --python '${dir}/.venv/bin/python' -r '${dir}/requirements.txt'
            """
          }
        }
      }
    }

    stage('Test') {
      when {
        beforeAgent true
        not {
          changelog '\\[skip ci\\]'
        }
      }

      steps {
        script {
          withReport('Tests', 'make test PYTHON="$PYTHON" NODE="$NODE"')
        }
      }
    }
  }
}

/**
 * Run a command and publish a GitHub check named checkName for it: SUCCESS if
 * it passes, FAILURE with its console output if it fails. A failure fails the
 * build, so the check can gate merges.
 */
def withReport(checkName, command) {
  def logFile = "output-${checkName.replaceAll(/[^a-zA-Z0-9]/, "_")}.log"
  publishChecks(name: checkName, status: 'IN_PROGRESS', title: 'Running...')

  try {
    sh script: "set -o pipefail; ${command} 2>&1 | tee ${logFile}"
    publishChecks(name: checkName, conclusion: 'SUCCESS', summary: 'Check passed!')
  } catch (Exception e) {
    // GitHub caps a check's text at 65535 characters; the end holds the failures.
    def consoleOutput = readFile(logFile).trim()
    if (consoleOutput.length() > 60000) {
      consoleOutput = '...\n' + consoleOutput.substring(consoleOutput.length() - 60000)
    }
    publishChecks(
      name: checkName,
      conclusion: 'FAILURE',
      summary: "Command failed: ${e.message}",
      text: "### Console Output\n```\n${consoleOutput}\n```"
    )
    throw e
  } finally {
    sh "rm -f ${logFile}"
  }
}
