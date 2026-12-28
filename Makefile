.PHONY: tidy build build-win test clean

tidy:
	go mod tidy

build:
	go build -o caly ./cmd/caly

build-win:
	GOOS=windows GOARCH=amd64 go build -o caly.exe ./cmd/caly

test:
	go test -v ./...

clean:
	rm -f caly caly.exe
