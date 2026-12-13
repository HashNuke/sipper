defmodule Sipper.Protocol.ManagedAccountTest do
  use ExUnit.Case, async: false

  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  test "OPTIONS 200 is delivered to the owner once" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 200, "OK")
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    refute_receive {:sipper_options, ^probe, _other}, 100
    assert [%Message{method: "OPTIONS"}] = Peer.requests(peer)
  end

  test "a 404 final is a typed sip_final error" do
    peer = Peer.start(fn request -> Message.response(request, 404, "Not Found") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 404}}},
                   2_000
  end

  test "a 401 without account credentials is auth_required" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 401, "Unauthorized", [
          {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\""}
        ])
      end)

    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :auth_required, status: 401}}},
                   2_000
  end

  test "a silent peer ends the probe with timer_f" do
    peer = Peer.start(fn _request -> nil end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :timer_f}}}, 2_000
  end

  test "the raw client never receives a managed signed-request notification" do
    peer =
      Peer.start(fn request ->
        case Process.get(:raw_stage, 0) do
          0 ->
            Process.put(:raw_stage, 1)

            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\", qop=\"auth\""}
            ])

          _ ->
            Message.response(request, 200, "OK")
        end
      end)

    {:ok, client} = Sipper.Client.start_link(ip: {127, 0, 0, 1})

    {:ok, ref} =
      Sipper.Client.options(client, "sip:600@127.0.0.1",
        destination: {peer.ip, peer.port},
        credentials: [username: "u", password: "p"]
      )

    assert {:ok, {:response, %{status: 200}}} =
             Sipper.Client.await_event(ref, 2_000)
             |> then(fn
               {:ok, {:response, r}} -> {:ok, {:response, r}}
               other -> other
             end)

    refute_received {:sipper_request, _ref, _request}
  end

  test "invalid account configuration is rejected before binding" do
    assert {:error, %Error{kind: :invalid_option}} = Sipper.start_link(account: [])
  end

  test "a registered name addresses the account" do
    name = :"sipper_account_#{System.unique_integer([:positive])}"
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    {:ok, _ua} = Sipper.start_link(account: direct_account(peer), name: name)
    assert {:ok, probe} = Sipper.options(name, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
  end

  test "the account monitor reports close" do
    peer = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    {:ok, ua} = Sipper.start_link(account: direct_account(peer))
    ref = Sipper.monitor(ua)
    assert is_reference(ref)
    assert :ok = Sipper.close(ua)
    assert_receive {:DOWN, ^ref, :process, ^ua, :normal}, 2_000
  end

  test "a rejected direct target fails locally without a request" do
    {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@voice.example.test"])

    assert {:error, %Error{kind: :no_route}} =
             Sipper.options(ua, "sip:600@other.example.test")
  end

  test "timer F advances to the next candidate with a fresh branch" do
    silent = Peer.start(fn _request -> nil end)
    second = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    resolver = two_candidate_resolver([silent, second])
    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    first_requests = Peer.requests(silent)
    second_requests = Peer.requests(second)
    assert first_requests != []
    assert second_requests != []

    first_request = hd(first_requests)
    second_request = hd(second_requests)

    assert Message.call_id(first_request) == Message.call_id(second_request)
    assert Message.cseq(first_request) == Message.cseq(second_request)
    refute Message.top_via_branch(first_request) == Message.top_via_branch(second_request)

    first_branch = Message.top_via_branch(first_request)
    assert Enum.all?(first_requests, &(Message.top_via_branch(&1) == first_branch))
  end

  test "a 503 advances to the next candidate" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    accepting = Peer.start(fn request -> Message.response(request, 200, "OK") end)

    resolver = two_candidate_resolver([refusing, accepting])
    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000
    refusing_requests = Peer.requests(refusing)
    accepting_requests = Peer.requests(accepting)
    assert refusing_requests != []
    assert [_request] = accepting_requests

    assert Enum.all?(
             refusing_requests,
             &(Message.call_id(&1) == Message.call_id(hd(accepting_requests)))
           )
  end

  test "managed NXDOMAIN ends on the operation as no_route" do
    resolver = fn _name, _type -> {:error, :nxdomain} end
    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :no_route}}}, 2_000
  end

  test "auth: :none does not use account credentials" do
    peer =
      Peer.start(fn request ->
        if Message.get(request, "Authorization") == nil do
          Message.response(request, 401, "Unauthorized", [
            {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\", qop=\"auth\""}
          ])
        else
          Message.response(request, 200, "OK")
        end
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: direct_account(peer, credentials: [username: "u", password: "p"])
      )

    assert {:ok, probe} =
             Sipper.options(ua, "sip:600@127.0.0.1", auth: :none)

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :auth_required}}}, 2_000
    assert Enum.all?(Peer.requests(peer), &(Message.get(&1, "Authorization") == nil))
  end

  test "a candidate advance strips authorization" do
    challenged =
      Peer.start(fn request ->
        case Process.get(:challenged_stage, 0) do
          0 ->
            Process.put(:challenged_stage, 1)

            Message.response(request, 401, "Unauthorized", [
              {"WWW-Authenticate", "Digest realm=\"lab\", nonce=\"abc\", qop=\"auth\""}
            ])

          _ ->
            Message.response(request, 503, "Service Unavailable")
        end
      end)

    accepting = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    resolver = two_candidate_resolver([challenged, accepting])

    account =
      resolver_account(resolver, t1: 10) ++ [credentials: [username: "u", password: "p"]]

    {:ok, ua} = Sipper.start_link(account: account)
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    second = accepting |> Peer.requests() |> hd()
    assert Message.get(second, "Authorization") == nil
    assert Message.cseq(second) == {2, "OPTIONS"}
  end

  test "a failed destination is suppressed for the next probe" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    accepting = Peer.start(fn request -> Message.response(request, 200, "OK") end)
    resolver = two_candidate_resolver([refusing, accepting])

    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    first_ids =
      refusing
      |> Peer.requests()
      |> Enum.map(&Message.call_id/1)
      |> Enum.uniq()

    assert first_ids != []

    assert {:ok, probe2} = Sipper.options(ua, "sip:600@voice.example.test")
    assert_receive {:sipper_options, ^probe2, {:ok, 200}}, 2_000

    later_ids =
      refusing
      |> Peer.requests()
      |> Enum.map(&Message.call_id/1)
      |> Enum.uniq()

    assert later_ids -- first_ids == []
  end

  test "all suppressed destinations report targets_exhausted" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    resolver = two_candidate_resolver([refusing])

    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))

    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 503}}},
                   2_000

    assert {:ok, probe2} = Sipper.options(ua, "sip:600@voice.example.test")

    assert_receive {:sipper_options, ^probe2, {:error, %Error{kind: :targets_exhausted}}},
                   2_000
  end

  test "a 407 without a configured proxy is not retried" do
    peer =
      Peer.start(fn request ->
        Message.response(request, 407, "Proxy Authentication Required", [
          {"Proxy-Authenticate", "Digest realm=\"proxy-lab\", nonce=\"xyz\", qop=\"auth\""}
        ])
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: direct_account(peer, credentials: [username: "u", password: "p"])
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :auth_scope, status: 407}}},
                   2_000

    requests = Peer.requests(peer)
    assert [request] = requests
    assert Message.get(request, "Authorization") == nil
    assert Message.get(request, "Proxy-Authorization") == nil
  end

  test "a 407 with a configured proxy retries with proxy credentials" do
    peer =
      Peer.start(fn request ->
        case Process.get(:proxy_stage, 0) do
          0 ->
            Process.put(:proxy_stage, 1)

            Message.response(request, 407, "Proxy Authentication Required", [
              {"Proxy-Authenticate", "Digest realm=\"proxy-lab\", nonce=\"xyz\", qop=\"auth\""}
            ])

          _ ->
            Message.response(request, 200, "OK")
        end
      end)

    {:ok, ua} =
      Sipper.start_link(
        account:
          direct_account(peer,
            credentials: [username: "u", password: "p"],
            outbound_proxy: "sip:proxy.example.test"
          )
      )

    assert {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 2_000

    [first, second] = Peer.requests(peer)
    assert Message.get(first, "Proxy-Authorization") == nil
    assert Message.get(second, "Proxy-Authorization") != nil
    assert Message.cseq(second) == {2, "OPTIONS"}
  end

  test "the last 503 is reported when no candidate remains" do
    refusing = Peer.start(fn request -> Message.response(request, 503, "Service Unavailable") end)
    resolver = two_candidate_resolver([refusing])

    {:ok, ua} = Sipper.start_link(account: resolver_account(resolver, t1: 10))
    assert {:ok, probe} = Sipper.options(ua, "sip:600@voice.example.test")

    assert_receive {:sipper_options, ^probe, {:error, %Error{kind: :sip_final, status: 503}}},
                   2_000
  end

  @spec direct_account(Peer.t(), keyword()) :: keyword()
  defp direct_account(peer, opts \\ []) do
    [
      aor: "sip:600@127.0.0.1",
      next_hop: {peer.ip, peer.port}
    ] ++ opts
  end

  @spec resolver_account(function(), keyword()) :: keyword()
  defp resolver_account(resolver, opts) do
    [
      aor: "sip:600@voice.example.test",
      routing: :rfc3263,
      resolver: resolver,
      supported: [:udp]
    ] ++ opts
  end

  @spec two_candidate_resolver([Peer.t()]) :: (binary(), atom() -> term())
  defp two_candidate_resolver(peers) do
    srv =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {peer, index} ->
        %{
          type: :srv,
          priority: index * 10,
          weight: 1,
          port: peer.port,
          target: "edge#{index}.example.test",
          ttl: 60
        }
      end)

    addresses =
      peers
      |> Enum.with_index()
      |> Enum.map(fn {_peer, index} ->
        {{"edge#{index}.example.test", :a}, [%{type: :a, address: {127, 0, 0, 1}, ttl: 60}]}
      end)

    records =
      Map.merge(
        %{
          {"voice.example.test", :naptr} => [
            %{
              type: :naptr,
              order: 10,
              preference: 10,
              flags: "s",
              services: "SIP+D2U",
              regexp: "",
              replacement: "_sip._udp.voice.example.test",
              ttl: 60
            }
          ],
          {"_sip._udp.voice.example.test", :srv} => srv
        },
        Map.new(addresses)
      )

    fn name, type ->
      case Map.fetch(records, {name, type}) do
        {:ok, result} -> {:ok, result}
        :error -> {:error, :nodata}
      end
    end
  end
end
