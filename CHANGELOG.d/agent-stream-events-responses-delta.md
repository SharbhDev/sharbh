section: Fixed

* Extract OpenAI Responses `response.output_text.delta` frames in `LoopbackProxyTransport::stream_events`. The method now shares one private `sse_text_delta` helper with `stream()`, so `with_protocol(WireProtocol::OpenAiResponses)` streams deliver incremental text instead of zero deltas.
