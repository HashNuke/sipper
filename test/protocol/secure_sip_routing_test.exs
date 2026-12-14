defmodule Sipper.Protocol.SecureSipRoutingTest do
  use ExUnit.Case, async: false

  alias Sipper.{Error, Message}
  alias Sipper.Test.TLSPeer

  @service "voice.example.test"
  @advertised {"ua.example.test", 5091}

  setup_all do
    dir = Path.join(System.tmp_dir!(), "sipper_route_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(dir) end)
    {cert, key, ca} = TLSPeer.generate_cert(dir, @service, @service)
    %{cert: cert, key: key, ca: ca}
  end

  setup ctx do
    owner = self()

    handler = fn req ->
      send(owner, {:wire, req})

      case req.method do
        "OPTIONS" ->
          Message.response(req, 200, "OK")

        "INVITE" ->
          if ctx[:crossed], do: Process.put(:original_invite, req)
          response = invite_response(req, ctx[:contact])

          cond do
            ctx[:secure_prack] ->
              Process.put(:original_invite, req)

              contacts =
                case ctx.contact do
                  :absent -> []
                  :duplicate -> List.duplicate({"Contact", "<sips:callee@voice.example.test>"}, 2)
                  uri -> [{"Contact", "<#{uri}>"}]
                end

              Message.response(
                req,
                183,
                "Session Progress",
                contacts ++
                  [
                    {"Require", "100rel"},
                    {"RSeq", "17"},
                    {"Record-Route", "<sip:voice.example.test;lr>"}
                  ]
              )
              |> Message.put_first("To", Message.get(req, "To") <> ";tag=answered")
              |> Message.set_body("answer", "application/sdp")

            ctx[:cancel] ->
              Process.put(:original_invite, req)

              Message.response(req, 180, "Ringing")
              |> Message.put_first("To", Message.get(req, "To") <> ";tag=early")

            ctx[:refused] ->
              rejected =
                invite_response(req, "sips:callee@other.example.test")
                |> Message.put_first("To", Message.get(req, "To") <> ";tag=other")

              [rejected, response]

            ctx[:fork] ->
              rejected =
                invite_response(req, "sip:bad@voice.example.test")
                |> Message.put_first("To", Message.get(req, "To") <> ";tag=rejected")

              [rejected, response]

            ctx[:route] ->
              Message.add(response, "Record-Route", ctx.route)

            true ->
              response
          end

        "PRACK" ->
          Message.response(req, 200, "OK")

        "CANCEL" ->
          inv = Process.get(:original_invite)

          terminated =
            Message.response(inv, 487, "Request Terminated")
            |> Message.put_first("To", Message.get(inv, "To") <> ";tag=early")

          [Message.response(req, 200, "OK"), terminated]

        "BYE" ->
          ok = if ctx[:mixed] != true, do: Message.response(req, 200, "OK")

          if ctx[:crossed] do
            inv = Process.get(:original_invite)

            rejected =
              invite_response(inv, "sip:bad@voice.example.test")
              |> Message.put_first("To", Message.get(inv, "To") <> ";tag=late")

            [rejected, ok]
          else
            ok
          end

        "ACK" ->
          nil
      end
    end

    peer =
      TLSPeer.start(handler, ctx.cert, ctx.key,
        close_after: ctx[:disconnect] || false,
        refuse_new: ctx[:refused] || false
      )

    on_exit(fn -> TLSPeer.stop(peer) end)

    account = [
      aor: "sip:600@voice.example.test",
      transport: :tls,
      next_hop: {{127, 0, 0, 1}, peer.port},
      tls: [trust: {:cacertfile, ctx.ca}]
    ]

    %{peer: peer, account: account}
  end

  for scheme <- ["sip", "sips"] do
    @tag contact: "sips:callee@voice.example.test", direct_refresh: scheme
    test "direct #{scheme} TLS re-INVITE retains the advertised address on a secure target",
         ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

      {:ok, call} =
        Sipper.call(ua, "#{ctx.direct_refresh}:601@voice.example.test",
          offer: "first",
          transfer: true
        )

      assert_receive {:wire, %{method: "INVITE"}}, 1000
      assert_receive {:sipper_call, ^call, {:connected, _}}, 1000
      assert {:ok, _} = Sipper.reoffer(call, "next")
      assert_receive {:wire, %{method: "INVITE"} = request}, 1000
      assert Message.get(request, "Contact") == "<sips:600@ua.example.test:5091>"
    end
  end

  @spec invite_response(Message.t(), binary() | :absent | nil) :: Message.t()
  defp invite_response(req, nil) do
    Message.response(req, 486, "Busy Here")
    |> Message.put_first("To", Message.get(req, "To") <> ";tag=busy")
  end

  defp invite_response(req, contact) do
    headers = if contact == :absent, do: [], else: [{"Contact", "<#{contact}>"}]

    Message.response(req, 200, "OK", headers)
    |> Message.put_first("To", Message.get(req, "To") <> ";tag=answered")
    |> Message.set_body("answer", "application/sdp")
  end

  @tag contact: "sips:callee@voice.example.test"
  test "a private delayed ACK retains the verified route beyond Timer M", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    parent = self()

    responder =
      spawn(fn ->
        receive do
          {:sipper_call, call, {:offer, "answered", exchange, :ack, _, _}} ->
            send(parent, {:primary, Sipper.answer(call, exchange, "local")})
        end

        Process.sleep(:infinity)
      end)

    fallback =
      spawn(fn ->
        receive do
          {:sipper_fallback, call, {:decline_needed, "private", exchange, _, _}} ->
            send(parent, :private_ready)

            receive do
              :release ->
                send(parent, {:result, Sipper.answer(call, exchange, {:decline, "decline"})})
            end
        end

        Process.sleep(:infinity)
      end)

    on_exit(fn -> for pid <- [responder, fallback], do: Process.exit(pid, :kill) end)

    {:ok, call} =
      Sipper.call(ua, "sips:601@voice.example.test",
        offer: :delayed,
        responder: responder,
        fallback: fallback
      )

    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:primary, {:ok, :connected}}, 1000
    assert_receive {:wire, %{method: "ACK", body: "local"}}, 1000
    assert_receive {:sipper_call, ^call, {:connected, _}}, 1000
    :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE"}}, 1000
    assert_receive {:sipper_call, ^call, {:ended, :local, _}}, 1000

    late =
      invite_response(inv, ctx.contact)
      |> Message.put_first("To", Message.get(inv, "To") <> ";tag=private")

    TLSPeer.respond(ctx.peer, late)
    assert_receive :private_ready, 1000
    endpoint = :sys.get_state(ua).endpoint
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert map_size(:sys.get_state(endpoint).owed_answers) == 1
    send(fallback, :release)
    assert_receive {:result, {:ok, :declined}}, 1000
    assert_receive {:wire, %{method: "ACK", body: "decline"}}, 1000
    assert_receive {:wire, %{method: "BYE"}}, 1000
    assert :ok = Sipper.close(ua)
  end

  for {missing, first} <- [{"a", true}, {"a", false}, {"z", true}, {"z", false}] do
    @tag mixed: true, contact: :absent, missing: missing, first: first
    test "mixed recovery with unanswered leg #{missing} and corrected leg first #{first}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
      await_accepted(ua)
      corrected = invite_response(inv, "sips:callee@voice.example.test")

      empty =
        corrected
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=" <> ctx.missing)
        |> Message.set_body("")
        |> Message.delete("Content-Type")

      TLSPeer.respond(ctx.peer, empty)
      assert_receive {:wire, %{method: "BYE"} = missing_bye}, 1000
      assert Message.to_tag(missing_bye) == ctx.missing
      :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ending, :local}}
      assert_receive {:sipper_call, ^call, {:ended, :local, {:unconfirmed, _}}}

      task =
        Task.async(fn ->
          wait_for(fn -> :sys.get_state(ua).closing != nil end)
          TLSPeer.respond(ctx.peer, corrected)
          wait_for(fn -> Enum.count(TLSPeer.requests(ctx.peer), &(&1.method == "BYE")) == 2 end)
          byes = TLSPeer.requests(ctx.peer) |> Enum.filter(&(&1.method == "BYE"))

          ordered =
            Enum.sort_by(
              byes,
              &(Message.to_tag(&1) == "answered"),
              if(ctx.first, do: :desc, else: :asc)
            )

          for bye <- ordered, do: TLSPeer.respond(ctx.peer, Message.response(bye, 200, "OK"))
          :ok = Sipper.TestInviteTimers.expire_accepted(ua)
        end)

      result = Sipper.close(ua, 2000)
      Task.await(task)
      assert result == :ok
      refute_received {:sipper_call, ^call, _}
    end
  end

  for target <- ["sips:callee@voice.example.test", "sip:bad@voice.example.test"] do
    @tag secure_prack: true, delayed_prack: true, contact: target
    test "delayed PRACK answer only uses a validated route for #{target}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      owner = self()

      responder =
        spawn(fn ->
          receive do
            {:sipper_call, call, {:offer, _, exchange, :prack, _, _}} ->
              send(owner, {:application_answer, Sipper.answer(call, exchange, "app bytes")})
              Process.sleep(:infinity)
          end
        end)

      fallback =
        spawn(fn ->
          receive do
            {:sipper_fallback, _, _} -> send(owner, :fallback_called)
          end

          Process.sleep(:infinity)
        end)

      on_exit(fn -> for pid <- [responder, fallback], do: Process.exit(pid, :kill) end)

      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test",
          offer: :delayed,
          reliable: :supported,
          responder: responder,
          fallback: fallback
        )

      assert_receive {:wire, %{method: "INVITE"} = inv}, 1500

      if String.starts_with?(ctx.contact, "sip:") do
        assert_receive {:sipper_call, ^call,
                        {:ending, {:failed, %Error{kind: :secure_route_required}}}},
                       1000

        assert_receive {:sipper_call, ^call, {:ended, _, :cancelled}}
        refute_received :fallback_called
        refute_received {:application_answer, _}
        refute_received {:wire, %{method: "PRACK"}}
      else
        assert_receive {:application_answer, {:ok, :answered}}, 1000
        assert_receive {:wire, %{method: "PRACK", body: "app bytes"} = prack}
        assert Message.get(prack, "Route") == "<sips:voice.example.test;lr>"

        final =
          invite_response(inv, ctx.contact)
          |> Message.set_body("")
          |> Message.delete("Content-Type")

        TLSPeer.respond(ctx.peer, final)
        assert_receive {:wire, %{method: "ACK", body: ""}}, 1000
        assert_receive {:sipper_call, ^call, {:connected, "answered"}}
        :ok = Sipper.hangup(call)
        assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
        :ok = Sipper.TestInviteTimers.expire_accepted(ua)
      end

      assert :ok = Sipper.close(ua)
    end
  end

  @tag secure_prack: true, contact: "sips:callee@voice.example.test"
  test "PRACK follows a secure early route and the final recomputes it", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

    {:ok, call} =
      Sipper.call(ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:wire, %{method: "PRACK"} = prack}, 1000
    assert prack.request_uri == ctx.contact
    assert Message.get(prack, "Route") == "<sips:voice.example.test;lr>"
    assert Message.get(prack, "RAck") == "17 1 INVITE"
    assert "SIP/2.0/TLS " <> _ = Message.get(prack, "Via")
    TLSPeer.respond(ctx.peer, invite_response(inv, ctx.contact))
    assert_receive {:wire, %{method: "ACK"} = ack}, 1500
    assert Message.get(ack, "Route") == nil
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}
    :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE"} = bye}
    assert Message.cseq(bye) == {3, "BYE"}
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  for target <- ["sip:bad@voice.example.test", :absent, :duplicate] do
    @tag secure_prack: true, contact: target
    test "invalid SIPS early target #{target} is classified before PRACK", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", reliable: :supported)

      assert_receive {:wire, %{method: "INVITE"}}, 1500

      assert_receive {:sipper_call, ^call,
                      {:ending, {:failed, %Error{kind: :secure_route_required, stage: :prack}}}},
                     1000

      assert_receive {:wire, %{method: "CANCEL"}}
      assert_receive {:wire, %{method: "ACK"}}
      refute_received {:wire, %{method: "PRACK"}}
      assert_receive {:sipper_call, ^call, {:ended, _, :cancelled}}
      assert :ok = Sipper.close(ua)
    end
  end

  @tag cancel: true
  test "CANCEL and transaction ACK use the live verified INVITE connection", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:sipper_call, ^call, {:progress, "early", 180}}, 1000
    assert :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "CANCEL"} = cancel}, 1000
    assert_receive {:wire, %{method: "ACK"} = ack}, 1000

    for request <- [cancel, ack] do
      assert Message.get(request, "Via") == Message.get(inv, "Via")
      assert request.request_uri == inv.request_uri
      assert Message.call_id(request) == Message.call_id(inv)
    end

    assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}
    assert TLSPeer.connections(ctx.peer) == 1
    assert :ok = Sipper.close(ua)
  end

  @tag recovery: true, contact: "sips:callee@voice.example.test", refused: true
  test "TCP refusal for another service cannot disqualify a sibling", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}, 1500
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
  end

  @tag recovery: true, contact: "sips:callee@voice.example.test"
  test "a corrected private Contact pays both ACKs and one BYE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:wire, %{method: "ACK"}}, 1500
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}

    for target <- [:absent, "sips:callee@voice.example.test"] do
      reply =
        invite_response(inv, target)
        |> Message.put_first("To", Message.get(inv, "To") <> ";tag=private")

      TLSPeer.respond(ctx.peer, reply)
    end

    assert_receive {:wire, %{method: "ACK"} = ack}, 1500
    assert Message.to_tag(ack) == "private"
    assert_receive {:wire, ^ack}
    assert_receive {:wire, %{method: "BYE"} = bye}
    assert Message.to_tag(bye) == "private"
    refute_receive {:wire, _}
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  for unresolved <- [true, false] do
    @tag recovery: true, contact: :absent, unresolved: unresolved
    test "private recovery during drain with another unresolved leg #{unresolved}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
      await_accepted(ua)
      assert :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ending, :local}}
      assert_receive {:sipper_call, ^call, {:ended, :local, {:unconfirmed, _}}}

      task =
        Task.async(fn ->
          wait_for(fn -> :sys.get_state(ua).closing != nil end)

          if ctx.unresolved do
            another =
              invite_response(inv, :absent)
              |> Message.put_first("To", Message.get(inv, "To") <> ";tag=other")

            TLSPeer.respond(ctx.peer, another)
          end

          TLSPeer.respond(ctx.peer, invite_response(inv, "sips:callee@voice.example.test"))
          wait_for(fn -> Enum.any?(TLSPeer.requests(ctx.peer), &(&1.method == "BYE")) end)
          :ok = Sipper.TestInviteTimers.expire_accepted(ua)
        end)

      result = Sipper.close(ua, 1800)

      if ctx.unresolved do
        assert {:error, %Error{kind: :drain_incomplete}} = result
      else
        assert :ok = result
      end

      Task.await(task)
      assert_receive {:wire, %{method: "ACK"} = ack}
      assert_receive {:wire, ^ack}
      assert_receive {:wire, %{method: "BYE"}}
      refute_receive {:sipper_call, ^call, _}
    end
  end

  @tag contact: "sips:callee@voice.example.test", crossed: true
  test "a blocked late sibling cannot finish the winner's pending BYE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:sipper_call, ^call, {:connected, _}}, 1500
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
  end

  @tag contact: "sips:callee@voice.example.test", fork: true
  test "a rejected Contact retires only that fork", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised, observer: self())
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"}}, 1500
    assert_receive {:wire, %{method: "ACK"} = ack}, 1500
    assert Message.to_tag(ack) == "answered"
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}, 500
    refute_received {:sipper_call, ^call, {:ending, _}}
    assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)

    assert_receive {:sipper_account, ^ua,
                    {:cleanup_failed, _, %Error{kind: :secure_route_required, stage: :ack}}},
                   1000

    assert :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE"} = bye}
    assert Message.to_tag(bye) == "answered"
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}
    refute_receive {:wire, _}
  end

  @tag contact: "sips:callee@other.example.test", disconnect: true
  test "ACK service verification reports the identity failure", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"}}, 1500
    await_accepted(ua)
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Error{kind: :tls_identity}},
                     {:unconfirmed, %Error{kind: :tls_identity}}}},
                   2000

    refute_receive {:wire, _}
  end

  @tag contact: "sips:callee@voice.example.test"
  test "BYE preserves a TLS handshake failure on reconnect", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:sipper_call, ^call, {:connected, _}}, 1500
    assert_receive {:wire, %{method: "ACK"}}, 1500
    monitor = Process.monitor(ctx.peer.pid)
    TLSPeer.stop(ctx.peer)
    assert_receive {:DOWN, ^monitor, :process, _, _}, 1000
    dir = Path.join(Path.dirname(ctx.ca), "replacement")
    {cert, key, _} = TLSPeer.generate_cert(dir, @service, @service)
    peer = TLSPeer.start(fn _ -> nil end, cert, key, port: ctx.peer.port)
    on_exit(fn -> TLSPeer.stop(peer) end)
    assert :ok = Sipper.hangup(call)

    assert_receive {:sipper_call, ^call,
                    {:ended, :local, {:unconfirmed, %Error{kind: :tls_handshake, stage: :bye}}}},
                   1500

    assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)
  end

  @tag contact: "sip:bad@voice.example.test"
  test "draining a blocked ACK keeps the closing cause and reports incomplete cleanup", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"}}, 1500
    await_accepted(ua)
    assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua, 350)

    assert_receive {:sipper_call, ^call,
                    {:ended, :closing, {:unconfirmed, %Error{kind: :secure_route_required}}}},
                   500
  end

  @spec await_accepted(pid(), non_neg_integer()) :: :ok
  defp await_accepted(ua, tries \\ 100)
  defp await_accepted(_, 0), do: flunk("INVITE did not enter Accepted")

  defp await_accepted(ua, tries) do
    endpoint = :sys.get_state(ua).endpoint

    if Enum.any?(:sys.get_state(endpoint).transactions, fn {_, record} ->
         record.tx.state == :accepted
       end) do
      :ok
    else
      Process.sleep(10)
      await_accepted(ua, tries - 1)
    end
  end

  @tag contact: "sips:callee@voice.example.test"
  test "a secure dialog uses TLS Via, the remote Contact and one verified connection", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    assert {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
    assert_receive {:wire, %{method: "ACK"} = ack}, 1500
    assert ack.request_uri == ctx.contact
    assert "SIP/2.0/TLS ua.example.test:5091;branch=" <> _ = Message.get(ack, "Via")
    refute Message.top_via_branch(inv) == Message.top_via_branch(ack)
    assert_receive {:sipper_call, ^call, {:connected, "answered"}}
    assert :ok = Sipper.hangup(call)
    assert_receive {:wire, %{method: "BYE"} = bye}, 1500
    assert bye.request_uri == ctx.contact
    assert "SIP/2.0/TLS " <> _ = Message.get(bye, "Via")
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1500
    assert TLSPeer.connections(ctx.peer) == 1
    assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  for {route, loose} <- [
        {"<sip:voice.example.test;lr>", true},
        {"<sip:voice.example.test>", false}
      ] do
    @tag contact: "sips:callee@voice.example.test", route: route, loose: loose
    test "TLS ACK and BYE preserve secure routing through #{route}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      assert {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"}}, 1500
      assert_receive {:wire, %{method: "ACK"} = ack}, 1500
      assert_receive {:sipper_call, ^call, {:connected, "answered"}}
      assert :ok = Sipper.hangup(call)
      assert_receive {:wire, %{method: "BYE"} = bye}, 1500

      for message <- [ack, bye] do
        if ctx.loose do
          assert message.request_uri == ctx.contact
          assert Message.get_all(message, "Route") == ["<sips:voice.example.test;lr>"]
        else
          assert message.request_uri == "sips:voice.example.test"
          assert Message.get_all(message, "Route") == ["<#{ctx.contact}>"]
        end
      end

      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 1500
      :ok = Sipper.TestInviteTimers.expire_accepted(ua)
      assert :ok = Sipper.close(ua)
    end
  end

  for contact <- [
        "sip:callee@voice.example.test",
        "sips:callee@voice.example.test;transport=udp",
        :absent
      ] do
    @tag contact: contact
    test "a secure INVITE cannot commit the forbidden Contact #{contact}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      assert {:ok, call} = Sipper.call(ua, "SIPS:601@voice.example.test", offer: "local")
      assert_receive {:wire, %{method: "INVITE"}}, 1500

      monitor = Process.monitor(call.flow)
      await_accepted(ua)
      refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
      assert :ok = Sipper.TestInviteTimers.expire_accepted(ua)

      assert_receive {:sipper_call, ^call,
                      {:ended, {:failed, %Error{kind: :secure_route_required}},
                       {:unconfirmed, %Error{kind: :secure_route_required}}}},
                     1500

      refute_received {:sipper_call, ^call, {:connected, _}}
      refute_receive {:wire, _}, 100
      assert_receive {:DOWN, ^monitor, :process, _, :normal}, 500
      # RFC 3261 §13.2.2.4 still requires an ACK. Expiry of Timer M
      # ends the retry window without settling that obligation.
      ref = call.ref
      assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} = Sipper.close(ua, 500)
    end
  end

  for scheme <- ["sip", "sips"] do
    @tag scheme: scheme
    test "#{scheme} over TLS preserves Contact policy and transaction ACK", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      uri = "#{ctx.scheme}:601@voice.example.test"
      assert {:ok, call} = Sipper.call(ua, uri, offer: "local")
      assert_receive {:wire, %{method: "INVITE"} = inv}, 1500
      assert inv.request_uri == uri
      assert Message.get(inv, "Contact") == "<#{ctx.scheme}:600@ua.example.test:5091>"
      assert "SIP/2.0/TLS ua.example.test:5091;" <> _ = via = Message.get(inv, "Via")
      assert_receive {:wire, %{method: "ACK"} = ack}, 1500
      assert Message.get(ack, "Via") == via
      assert ack.request_uri == uri
      assert_receive {:sipper_call, ^call, {:ended, {:failed, %{status: 486}}, :final_acked}}
      assert TLSPeer.sni(ctx.peer) == @service
      assert TLSPeer.connections(ctx.peer) == 1
      assert :ok = Sipper.close(ua)
    end
  end

  @tag handoff: true
  test "a dial queued for a vanished requester never starts a worker", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    endpoint = :sys.get_state(ua).endpoint
    {dead, monitor} = spawn_monitor(fn -> :ok end)
    assert_receive {:DOWN, ^monitor, :process, ^dead, _}
    :erlang.trace(endpoint, true, [:procs])
    opts = [destination: ctx.account[:next_hop], tls_reference: @service]

    GenServer.cast(
      endpoint,
      {:prepare_invite, make_ref(), "sips:601@voice.example.test", opts, dead}
    )

    :sys.get_state(endpoint)
    refute_receive {:trace, ^endpoint, :spawn, _, _}, 200
    assert :ok = Sipper.close(ua)
  end

  test "forced drain fences a stalled TLS probe even without calls", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account)
    endpoint = :sys.get_state(ua).endpoint
    target = "sips:601@voice.example.test"
    {:ok, first} = Sipper.options(ua, target)
    assert_receive {:sipper_options, ^first, {:ok, 200}}, 1500
    assert_receive {:wire, %{method: "OPTIONS"}}
    [socket] = Map.values(:sys.get_state(endpoint).conns)
    sender = elem(socket, 3)
    true = :erlang.suspend_process(sender)

    try do
      {:ok, probe} = Sipper.options(ua, target)

      wait_for(fn ->
        match?({:message_queue_len, n} when n > 0, Process.info(sender, :message_queue_len))
      end)

      assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua, 150)
      assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :closing}}}
    after
      if Process.alive?(sender), do: :erlang.resume_process(sender)
    end

    refute_receive {:wire, _}, 250
  end

  for pause <- [:sender, :both, :forced, :endpoint_loss, :flow_loss] do
    @tag handoff: true, pause: pause
    test "a claimed TLS write is fenced on shutdown with #{pause}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      if ctx.pause == :endpoint_loss, do: Process.unlink(ua)
      endpoint = :sys.get_state(ua).endpoint
      true = :erlang.suspend_process(ctx.peer.pid)

      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 700)

      await_dial(endpoint)
      true = :erlang.suspend_process(call.flow)
      true = :erlang.resume_process(ctx.peer.pid)
      wait_for(fn -> map_size(:sys.get_state(endpoint).conns) == 1 end)
      [socket] = Map.values(:sys.get_state(endpoint).conns)
      # Pinned OTP 28 ssl_api.hrl payload_sender. No production tuple access.
      sender = elem(socket, 3)
      true = :erlang.suspend_process(sender)
      controller = elem(socket, 2)
      if ctx.pause == :both, do: :erlang.suspend_process(controller)
      true = :erlang.resume_process(call.flow)

      try do
        wait_for(fn ->
          match?({:message_queue_len, n} when n > 0, Process.info(sender, :message_queue_len))
        end)

        cond do
          ctx.pause == :flow_loss ->
            Process.exit(call.flow, :kill)
            assert_receive {:sipper_call, ^call, {:ended, _, {:unconfirmed, _}}}, 1000

          ctx.pause == :endpoint_loss ->
            monitor = Process.monitor(call.flow)
            Process.exit(endpoint, :kill)
            assert_receive {:DOWN, ^monitor, :process, _, _}, 1000

          ctx.pause == :forced ->
            assert {:error, %Error{kind: :drain_incomplete}} = Sipper.close(ua, 150)

          true ->
            assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 1000

            assert_receive {:sipper_call, ^call,
                            {:ended, :setup_timeout, {:unconfirmed, %Error{stage: :invite}}}},
                           1500
        end
      after
        if Process.alive?(sender), do: :erlang.resume_process(sender)

        if ctx.pause == :both do
          Process.sleep(100)
          if Process.alive?(controller), do: :erlang.resume_process(controller)
        end
      end

      refute_receive {:wire, _}, 250

      if ctx.pause in [:both, :sender, :flow_loss] do
        assert :sys.get_state(endpoint).conns == %{}
        assert MapSet.size(:sys.get_state(endpoint).tls_sockets) == 0
        assert {:ok, next} = Sipper.call(ua, "sips:602@voice.example.test", offer: "local")

        assert_receive {:wire, %{method: "INVITE", request_uri: "sips:602@voice.example.test"}},
                       1500

        assert_receive {:sipper_call, ^next, {:ended, _, :final_acked}}, 1000
        assert :ok = Sipper.close(ua)
      end
    end
  end

  @tag handoff: true
  test "a passive TLS socket is registered before ownership transfer", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    endpoint = :sys.get_state(ua).endpoint
    true = :erlang.suspend_process(ctx.peer.pid)
    {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
    worker = await_dial(endpoint)
    true = :erlang.suspend_process(endpoint)
    true = :erlang.resume_process(ctx.peer.pid)

    try do
      wait_for(fn ->
        {:messages, messages} = Process.info(endpoint, :messages)
        Enum.any?(messages, &(elem(&1, 0) in [:stream_handoff, :stream_dialed]))
      end)

      {:messages, messages} = Process.info(endpoint, :messages)
      assert {:stream_handoff, _, socket} = Enum.find(messages, &(elem(&1, 0) == :stream_handoff))
      controller = elem(socket, 2)
      monitor = Process.monitor(controller)
      Process.exit(worker, :kill)
      assert :ok = Sipper.hangup(call)
      assert_receive {:DOWN, ^monitor, :process, ^controller, _}, 800
    after
      :erlang.resume_process(endpoint)
    end

    assert_receive {:sipper_call, ^call, {:ended, :local, :no_request}}
    assert {:ok, _} = Sipper.call(ua, "sips:602@voice.example.test", offer: "local")
    assert_receive {:wire, %{method: "INVITE", request_uri: "sips:602@voice.example.test"}}, 1500
  end

  for outcome <- [:local, :setup_timeout] do
    @tag outcome: outcome
    test "queued INVITE observes #{outcome} after TLS readiness", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      endpoint = :sys.get_state(ua).endpoint
      true = :erlang.suspend_process(ctx.peer.pid)
      timeout = if ctx.outcome == :local, do: 20_000, else: 700

      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: timeout)

      await_dial(endpoint)
      true = :erlang.suspend_process(call.flow)
      true = :erlang.resume_process(ctx.peer.pid)

      try do
        wait_for(fn -> map_size(:sys.get_state(endpoint).conns) == 1 end)
        true = :erlang.suspend_process(endpoint)
      after
        :erlang.resume_process(call.flow)
      end

      try do
        wait_for(fn ->
          match?({:message_queue_len, n} when n > 0, Process.info(endpoint, :message_queue_len))
        end)

        if ctx.outcome == :local, do: assert(:ok == Sipper.hangup(call))
        outcome = ctx.outcome
        assert_receive {:sipper_call, ^call, {:ended, ^outcome, :no_request}}, 1000
      after
        :erlang.resume_process(endpoint)
      end

      refute_receive {:wire, _}, 200
      assert :ok = Sipper.close(ua)
    end
  end

  for lost <- [:flow, :endpoint] do
    @tag lost: lost
    test "TLS worker stops when its #{lost} exits", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
      Process.unlink(ua)
      endpoint = :sys.get_state(ua).endpoint
      true = :erlang.suspend_process(ctx.peer.pid)

      try do
        {:ok, call} = Sipper.call(ua, "sips:601@voice.example.test", offer: "local")
        worker = await_dial(endpoint)
        monitor = Process.monitor(worker)
        Process.exit(if(ctx.lost == :flow, do: call.flow, else: endpoint), :kill)
        assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 400
      after
        :erlang.resume_process(ctx.peer.pid)
        if Process.alive?(ua), do: Process.exit(ua, :kill)
      end
    end
  end

  @spec await_dial(pid()) :: pid()
  defp await_dial(endpoint) do
    wait_for(fn -> map_size(:sys.get_state(endpoint).stream_dials) == 1 end)
    [dial] = Map.values(:sys.get_state(endpoint).stream_dials)
    dial.worker
  end

  @spec wait_for((-> boolean()), non_neg_integer()) :: :ok
  defp wait_for(check, attempts \\ 100)
  defp wait_for(_, 0), do: flunk("timed out waiting for TLS handoff")

  defp wait_for(check, attempts) do
    if check.() do
      :ok
    else
      Process.sleep(5)
      wait_for(check, attempts - 1)
    end
  end

  test "hangup during the initial dial stops setup before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 1500)

      Process.sleep(100)
      assert :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, :no_request}}, 350
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  test "a second setup timeout is independent of a stalled TLS dial", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, first} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 1200)

      Process.sleep(100)

      {:ok, second} =
        Sipper.call(ua, "sips:602@voice.example.test", offer: "local", setup_timeout: 70)

      assert_receive {:sipper_call, ^second, {:ended, :setup_timeout, :no_request}}, 350
      assert_receive {:sipper_call, ^first, {:ended, :setup_timeout, :no_request}}, 1500
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  test "the setup deadline bounds the TLS handshake before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    true = :erlang.suspend_process(ctx.peer.pid)

    try do
      {:ok, call} =
        Sipper.call(ua, "sips:601@voice.example.test", offer: "local", setup_timeout: 70)

      Process.sleep(250)
      assert_received {:sipper_call, ^call, {:ended, :setup_timeout, :no_request}}
    after
      :erlang.resume_process(ctx.peer.pid)
    end

    refute_receive {:wire, _}, 200
    assert :ok = Sipper.close(ua)
  end

  for {param, kind} <- [
        {"transport=udp", :secure_route_required},
        {"transport=tcp;Transport=udp", :invalid_target},
        {"maddr=voice.example.test", :invalid_target}
      ] do
    @tag param: param, kind: kind
    test "validate the TLS proxy before applying the socket pin for #{param}", ctx do
      account = Keyword.put(ctx.account, :outbound_proxy, "sips:voice.example.test;#{ctx.param}")
      {:ok, ua} = Sipper.start_link(account: account, advertised: @advertised)

      assert {:error, %Error{kind: kind, stage: :admit}} =
               Sipper.call(ua, "sips:601@voice.example.test", offer: "local")

      assert kind == ctx.kind
      assert :ok = Sipper.close(ua)
      assert TLSPeer.connections(ctx.peer) == 0
    end
  end

  for param <- ["transport=tcp;Transport=udp", "maddr=voice.example.test", "x=1;X=2"] do
    @tag param: param
    test "reject ambiguous direct TLS call destination #{param}", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

      assert {:error, %Error{kind: :invalid_target, stage: :admit}} =
               Sipper.call(ua, "sips:601@voice.example.test;#{ctx.param}", offer: "local")

      assert :ok = Sipper.close(ua)
      assert TLSPeer.connections(ctx.peer) == 0
    end
  end

  test "TLS call admission requires an advertised Contact", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account)

    assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
             Sipper.call(ua, "sips:601@voice.example.test", offer: "local")

    assert :ok = Sipper.close(ua)
    assert TLSPeer.connections(ctx.peer) == 0
  end

  test "TLS call admission refuses invalid secure targets before a pinned hop", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)

    for {target, kind} <- [
          {"sips:601@voice.example.test;transport=udp", :secure_route_required},
          {"sips:601@127.0.0.1", :secure_route_required},
          {"sips:601@voice.example.test;transport=tls", :invalid_target},
          {"sips:601@voice.example.test?x=y", :invalid_target}
        ] do
      assert {:error, %Error{kind: ^kind, stage: :admit}} =
               Sipper.call(ua, target, offer: "local")
    end

    assert :ok = Sipper.close(ua)
    assert TLSPeer.connections(ctx.peer) == 0
  end

  test "a TLS call reports the identity failure before INVITE", ctx do
    {:ok, ua} = Sipper.start_link(account: ctx.account, advertised: @advertised)
    assert {:ok, call} = Sipper.call(ua, "sips:601@other.example.test", offer: "local")

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{kind: :tls_identity, stage: :route}}, :no_request}},
                   2000

    assert TLSPeer.bytes_received(ctx.peer) == 0
    assert :ok = Sipper.close(ua)
  end
end
