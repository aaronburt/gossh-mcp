FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gossh-mcp .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /gossh-mcp /gossh-mcp
EXPOSE 8080
ENTRYPOINT ["/gossh-mcp"]
CMD ["/config/gossh.json"]
