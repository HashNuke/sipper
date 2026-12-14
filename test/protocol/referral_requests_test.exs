defmodule Sipper.Protocol.ReferralRequestsTest do
  use ExUnit.Case, async: true
  alias Sipper.{Message, Referral}

  @spec notification(binary(), binary()) :: Message.t()
  defp notification(state, fragment) do
    Message.request("NOTIFY", "sip:600@example.test;gr")
    |> Message.add("Event", "refer;id=1")
    |> Message.add("Subscription-State", state)
    |> Message.set_body(fragment, "message/sipfrag;version=2.0")
  end

  test "the same status line is valid sipfrag and incomplete as a transport message" do
    body = "SIP/2.0 486 Busy Here\r\n"

    assert Referral.evidence(notification("terminated;reason=noresource", body)) ==
             {:ok, :terminated, 486, nil}

    for framing <- [:stream, :datagram] do
      refute match?({:ok, _, _}, Message.parse(body, framing: framing))
    end
  end

  test "REFER acceptance never supplies action success" do
    for status <- [200, 202] do
      assert Referral.outcome(:accepted, status) == :accepted
    end

    for status <- 100..699 do
      expected =
        cond do
          status < 200 -> :invalid_notify
          status < 300 -> :succeeded
          true -> :sip_final
        end

      assert Referral.outcome(:terminated, status) == expected
    end
  end

  test "only the first sipfrag line determines status and termination ignores expiry" do
    msg =
      notification(
        "Terminated;reason=noresource;expires=1",
        "SIP/2.0 486 Busy\r\nX-Note: SIP/2.0 200 OK\r\n"
      )

    assert Referral.evidence(msg) == {:ok, :terminated, 486, nil}

    assert Referral.evidence(notification("active;expires=9", "SIP/2.0 180 Ringing\r\n")) ==
             {:ok, :active, 180, 9}

    assert Referral.evidence(notification("pending;expires=0", "SIP/2.0 100 Trying\r\n")) ==
             {:ok, :pending, 100, 0}
  end

  test "invalid correlated NOTIFY cannot complete an action" do
    good = notification("terminated", "SIP/2.0 200 OK\r\n")

    for bad <- [
          Message.add(good, "Subscription-State", "active"),
          Message.add(good, "Content-Type", "message/sipfrag"),
          Message.put(good, "Content-Type", "text/plain"),
          Message.put(good, "Subscription-State", "terminated-extra"),
          Message.put(good, "Subscription-State", "active;expires=5;Expires=8"),
          Message.put(good, "Subscription-State", "active;expires=abc"),
          Message.put(good, "Subscription-State", "pending;expires=\"8\""),
          notification("terminated", "SIP/2.0 100 Trying\r\n"),
          notification("terminated", "SIP/2.0 2000 OK\r\n"),
          notification("terminated", "noise SIP/2.0 200 OK\r\n"),
          notification("terminated", "SIP/2.0 200 OK\n"),
          notification("terminated", "SIP/2.0 200 OK\r\n" <> String.duplicate("x", 4096))
        ] do
      assert Referral.evidence(bad) == :invalid_notify
    end
  end

  for {header, value} <- [
        {"Content-Type", "message/sipfrag;version=1.0"},
        {"Content-Type", "message/sipfrag;version=2.0;VERSION=2.0"},
        {"Subscription-State", "terminated;reason"},
        {"Subscription-State", ~s(terminated;reason="noresource")},
        {"Subscription-State", "terminated;retry-after=no"}
      ] do
    @tag field: header, value: value
    test "invalid #{value} cannot declare success", ctx do
      request =
        notification("terminated", "SIP/2.0 200 OK\r\n") |> Message.put(ctx.field, ctx.value)

      assert Referral.evidence(request) == :invalid_notify
    end
  end

  test "a mismatched event or ambiguous id cannot consume the transfer" do
    good = notification("terminated", "SIP/2.0 200 OK\r\n")
    assert Referral.matches?(good, 1)
    assert Referral.matches?(Message.put(good, "Event", "refer"), 1)

    for event <- ["refer;id=2", "Refer;id=1;ID=1", "refer;id=\"1\"", "referx", "presence"] do
      refute Referral.matches?(Message.put(good, "Event", event), 1)
    end
  end

  for value <- ["Refer;id=1", "REFER"] do
    @tag event: value
    test "package matching preserves #{value} case", ctx do
      msg = notification("terminated", "SIP/2.0 200 OK\r\n")
      refute Referral.matches?(Message.put(msg, "Event", ctx.event), 1)
    end
  end

  for {name, bytes} <- [
        second: "OK\r\nSIP/2.0 486 Busy\r\n",
        partial: "OK\r\nX-Note: incomplete",
        call_id: "OK\r\nCall-ID: this is invalid\r\n",
        body: "OK\r\n\r\nundeclared",
        size: "OK\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\nxx",
        via: "OK\r\nVia: SIP/2.0/UDP ;branch=z9hG4bK29342a\r\n",
        tags: "OK\r\nFrom: <sip:a@example.test>;tag=a;tag=b\r\n",
        empty: "OK\r\nTo: <>;tag=a\r\n",
        reason: <<255, 13, 10>>,
        escape: "%GZ\r\n"
      ] do
    @tag invalid_fragment: bytes
    test "reject invalid fragment #{name}", ctx do
      msg = notification("terminated", "SIP/2.0 200 " <> ctx.invalid_fragment)
      assert Referral.evidence(msg) == :invalid_notify
    end
  end

  @tag :valid_fragment
  test "accept case-insensitive SIP version, optional headers and declared binary bodies" do
    for extra <- [
          "",
          "Call-ID: value@host\r\nX-Note: hi\r\n more\r\n",
          "Content-Type: application/octet-stream\r\nContent-Length: 2\r\n\r\n" <> <<255, 0>>
        ] do
      msg = notification("terminated", "sip/2.0 200 OK%20yes\r\n" <> extra)
      assert Referral.evidence(msg) == {:ok, :terminated, 200, nil}
    end
  end

  for field <- [
        "Contact: <>",
        "Contact: <sip:a@@example.test>",
        "Contact: <sip:@example.test>",
        "Contact: <sip:a:b:c@example.test>",
        "Contact: <sip:a@example.test;foo=>",
        "Contact: <sip:a@example.test;transport=tcp;Transport=udp>",
        "Contact: <sip:a@example.test;ttl=400>",
        "Contact: <sip:a@example.test?header>",
        "Contact: <sip:a@example.test?=value>",
        "Record-Route: <sip:node.test;lr;lr>",
        "Via: SIP/2.0/UDP server.test:notaport",
        "Via: SIP/2.0/UDP server.test;branch=a;branch=b",
        "From: <sip:test@host>;x==foo"
      ] do
    @tag optional_bad: field
    test "do not normalize invalid #{field} into success", ctx do
      msg = notification("terminated", "SIP/2.0 200 OK\r\n#{ctx.optional_bad}\r\n")
      assert Referral.evidence(msg) == :invalid_notify
    end
  end

  for field <- [
        "Content-Length: 500",
        "Retry-After: 1800 (busy;duration=5);duration=600",
        "Retry-After: 0 (busy (here;duration=5));duration=600",
        "Contact: <sip:a;?b:p@node.test;foo=value?h=>",
        "Via: SIP / 2.0 / UDP  server.test : 5060;branch=a",
        "To: <tel:+14085551212>;tag=t"
      ] do
    @tag optional_good: field
    test "accept optional #{field}", ctx do
      msg = notification("terminated", "SIP/2.0 200 OK\r\n#{ctx.optional_good}\r\n")
      assert Referral.evidence(msg) == {:ok, :terminated, 200, nil}
    end
  end

  for {name, value} <- [
        duplicate: "Content-Type: text/plain;a=1;A=2",
        disposition: "Content-Disposition: ;",
        retry: "Retry-After: never",
        extension: "X-Test: " <> <<255>>,
        leading: " X-Test: value",
        expires: "Contact: <sip:a@example.test>;expires=no",
        route: "Record-Route: sip:server.test;lr",
        bracket: "Via: SIP/2.0/UDP [abc]",
        received: "Via: SIP/2.0/UDP host;received=server.test",
        ttl: "Via: SIP/2.0/UDP host;ttl=foo"
      ] do
    @tag malformed_header: value
    test "reject malformed optional #{name}", ctx do
      msg = notification("terminated", "SIP/2.0 200 OK\r\n#{ctx.malformed_header}\r\n")
      assert Referral.evidence(msg) == :invalid_notify
    end
  end

  @tag :ipv6_via
  test "received permits unbracketed IPv6" do
    msg =
      notification(
        "terminated",
        "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP host;received=2001:db8::1\r\n"
      )

    assert Referral.evidence(msg) == {:ok, :terminated, 200, nil}
  end
end
