defmodule Sipper.Protocol.MessageTest do
  use ExUnit.Case, async: true

  alias Sipper.{Address, Message, URI}

  @options_wire "OPTIONS sip:bob@example.com SIP/2.0\r\n" <>
                  "Via: SIP/2.0/UDP 127.0.0.1:5060;rport;branch=z9hG4bK-one\r\n" <>
                  "From: Alice <sip:alice@example.com>;tag=from-one\r\n" <>
                  "To: <sip:bob@example.com>\r\n" <>
                  "Call-ID: call-one\r\n" <>
                  "CSeq: 1 OPTIONS\r\n" <>
                  "Max-Forwards: 70\r\n" <>
                  "l: 0\r\n\r\n"

  @response_wire "SIP/2.0 200 OK\r\n" <>
                   "v: SIP/2.0/UDP 127.0.0.1:5060;rport=5060;branch=z9hG4bK-one\r\n" <>
                   "f: Alice <sip:alice@example.com>;tag=from-one\r\n" <>
                   "t: <sip:bob@example.com>;tag=to-one\r\n" <>
                   "i: call-one\r\n" <>
                   "CSeq: 1 OPTIONS\r\n" <>
                   "Content-Length: 0\r\n\r\n"

  test "parses and re-encodes literal request wire bytes" do
    assert {:ok, message, ""} = Message.parse(@options_wire)
    assert message.method == "OPTIONS"
    assert message.request_uri == "sip:bob@example.com"
    assert Message.get(message, "Via") == "SIP/2.0/UDP 127.0.0.1:5060;rport;branch=z9hG4bK-one"
    assert Message.get(message, "Content-Length") == "0"
    assert Message.get(message, "Call-ID") == "call-one"
    assert Message.top_via_branch(message) == "z9hG4bK-one"
    assert Message.cseq(message) == {1, "OPTIONS"}

    assert IO.iodata_to_binary(Message.encode(message)) == @options_wire
  end

  test "parses a literal response and emits a SIP/2.0 status line" do
    assert {:ok, message, ""} = Message.parse(@response_wire)
    assert message.status == 200
    assert message.reason == "OK"
    assert Message.get(message, "To") == "<sip:bob@example.com>;tag=to-one"

    encoded = IO.iodata_to_binary(Message.encode(message))
    assert String.starts_with?(encoded, "SIP/2.0 200 OK\r\n")
    assert encoded =~ "\r\nContent-Length: 0\r\n"
  end

  test "a coalesced stream read leaves exactly the second message" do
    second = Message.encode(Message.response(486, "Busy Here"))
    stream = @response_wire <> IO.iodata_to_binary(second)

    assert {:ok, first, rest} = Message.parse(stream)
    assert first.status == 200
    assert rest == IO.iodata_to_binary(second)
    assert {:ok, second_message, ""} = Message.parse(rest)
    assert second_message.status == 486
  end

  test "an empty body does not swallow the following stream message" do
    empty_body = @response_wire
    following = "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"

    assert {:ok, _first, rest} = Message.parse(empty_body <> following)
    assert rest == following
  end

  test "replacing a header keeps its original position" do
    message =
      Message.request("OPTIONS", "sip:bob@example.com")
      |> Message.add("Via", "SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK")
      |> Message.add("From", "<sip:alice@example.com>;tag=one")
      |> Message.add("To", "<sip:bob@example.com>")
      |> Message.put("From", "<sip:alice@example.com>;tag=two")

    assert Enum.map(message.headers, &elem(&1, 0)) == ["Via", "From", "To"]
    assert Message.get(message, "From") == "<sip:alice@example.com>;tag=two"
  end

  test "trims only optional whitespace around header values" do
    wire = String.replace(@response_wire, "CSeq: 1 OPTIONS", "CSeq:\t 1 OPTIONS \t")

    assert {:ok, message, ""} = Message.parse(wire)
    assert Message.get(message, "CSeq") == "1 OPTIONS"
  end

  test "rejects conflicting Content-Length fields and truncated datagrams" do
    conflicting =
      String.replace(@options_wire, "l: 0", "Content-Length: 0\r\nContent-Length: 4")

    assert {:error, :conflicting_content_length} = Message.parse(conflicting)

    truncated = String.replace(@options_wire, "l: 0", "Content-Length: 4")
    assert {:error, :truncated_body} = Message.parse(truncated, framing: :datagram)
  end

  test "rejects signed and duplicate Content-Length fields including compact l" do
    signed = String.replace(@options_wire, "l: 0", "Content-Length: +0")
    assert {:error, :invalid_content_length} = Message.parse(signed)

    duplicate =
      String.replace(@options_wire, "l: 0", "Content-Length: 0\r\nl: 0")

    assert {:error, :conflicting_content_length} = Message.parse(duplicate)
  end

  test "accepts HCOLON whitespace around the colon and tab-separated CSeq values" do
    spaced = String.replace(@options_wire, "CSeq: 1 OPTIONS", "CSeq :\t1\tOPTIONS")
    assert {:ok, message, ""} = Message.parse(spaced)
    assert Message.get(message, "CSeq") == "1\tOPTIONS"
    assert Message.cseq(message) == {1, "OPTIONS"}

    tabbed = String.replace(@options_wire, "CSeq: 1 OPTIONS", "CSeq\t:\t1 OPTIONS")
    assert {:ok, message, ""} = Message.parse(tabbed)
    assert Message.cseq(message) == {1, "OPTIONS"}

    invalid = String.replace(@options_wire, "CSeq: 1 OPTIONS", "Bad Header: x")
    assert {:error, :invalid_header_name} = Message.parse(invalid)
  end

  test "address tags and parameters do not leak across angle-bracket boundaries" do
    to = Address.parse("<sip:bob@example.com;tag=inside>;tag=real")
    assert Address.param(to, "tag") == "real"
    assert to.uri.params == [{"tag", "inside"}]

    bare = Address.parse("sip:user@example.com;expires=60;foo=1")
    assert Address.param(bare, "expires") == "60"
    assert Address.param(bare, "foo") == "1"
    refute Enum.any?(bare.uri.params, fn {name, _} -> name in ["expires", "foo"] end)

    quoted = Address.parse("\"Alice <alias>\" <sip:alice@example.com>;tag=real")
    assert quoted.display_name == "\"Alice <alias>\""
    assert Address.param(quoted, "tag") == "real"
  end

  test "URI userinfo before the query is preserved" do
    uri = URI.parse("sip:a?b@127.0.0.1:5068")
    assert uri.user == "a?b"
    assert uri.host == "127.0.0.1"
    assert uri.port == 5068
    assert uri.headers == []

    with_headers = URI.parse("sip:user@example.com?subject=hello")
    assert with_headers.user == "user"
    assert with_headers.host == "example.com"
    assert with_headers.headers == [{"subject", "hello"}]

    assert URI.parse("sip:[::1]bad") == nil
    assert URI.parse("sip:[::1]").host == "::1"
    assert URI.parse("sip:[::1]:5070").port == 5070
  end

  test "stream framing ignores CRLF before a start line" do
    assert {:incomplete, _} = Message.parse("\r")
    assert {:ok, message, ""} = Message.parse("\r\n" <> @response_wire)
    assert message.status == 200

    second = IO.iodata_to_binary(Message.encode(Message.response(202, "Accepted")))
    coalesced = @response_wire <> "\r\n" <> second
    assert {:ok, first, rest} = Message.parse(coalesced)
    assert first.status == 200
    assert rest == "\r\n" <> second
    assert {:ok, accepted, ""} = Message.parse(rest)
    assert accepted.status == 202
  end

  test "invalid header bytes and invalid UTF-8 return bounded errors" do
    invalid_name =
      "OPTIONS sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK\r\n\xFF: x\r\n\r\n"

    assert {:error, _reason} = Message.parse(invalid_name)

    invalid_value =
      <<"OPTIONS sip:b@example.com SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK\r\nX-Test: ",
        0xFF, "\r\n\r\n">>

    refute match?({:ok, _, _}, Message.parse(invalid_value))
  end
end
