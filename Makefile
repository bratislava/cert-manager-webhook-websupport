OS ?= $(shell go env GOOS)
ARCH ?= $(shell go env GOARCH)

IMAGE_NAME := "cert-manager-webhook-websupport"
IMAGE_TAG := "latest"
NAMESPACE := "cert-manager"

OUT := $(shell pwd)/_out

ENVTEST_K8S_VERSION ?= 1.27.1
ENVTEST_BIN_DIR := $(shell pwd)/_test/kubebuilder/bin

$(shell mkdir -p "$(OUT)")
export TEST_ASSET_ETCD=$(ENVTEST_BIN_DIR)/etcd
export TEST_ASSET_KUBE_APISERVER=$(ENVTEST_BIN_DIR)/kube-apiserver
export TEST_ASSET_KUBECTL=$(ENVTEST_BIN_DIR)/kubectl

.PHONY: test test-unit clean clean-kubebuilder build rendered-manifest.yaml

test-unit:
	go test -v -race ./...

test: _test/kubebuilder
	go test -v -race -tags=conformance ./...

_test/kubebuilder:
	curl -fsSL https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v$(ENVTEST_K8S_VERSION)/envtest-v$(ENVTEST_K8S_VERSION)-$(OS)-$(ARCH).tar.gz -o envtest-tools.tar.gz
	mkdir -p _test/kubebuilder/bin
	tar -xzf envtest-tools.tar.gz --strip-components=2 -C _test/kubebuilder/bin
	rm -f envtest-tools.tar.gz

clean: clean-kubebuilder

clean-kubebuilder:
	rm -Rf _test/kubebuilder

build:
	docker build -t "$(IMAGE_NAME):$(IMAGE_TAG)" .

.PHONY: rendered-manifest.yaml
rendered-manifest.yaml:
	helm template \
		--set image.repository=$(IMAGE_NAME) \
		--set image.tag=$(IMAGE_TAG) \
		--namespace=$(NAMESPACE) \
		cert-manager-webhook-websupport \
		deploy/cert-manager-webhook-websupport > "$(OUT)/rendered-manifest.yaml"
