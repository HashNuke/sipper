# Sipper

**Add SIP calling to your Elixir application.**

[![Hex](https://img.shields.io/hexpm/v/sipper.svg)](https://hex.pm/packages/sipper)
[![CI](https://github.com/HashNuke/sipper/actions/workflows/check.yml/badge.svg)](https://github.com/HashNuke/sipper/actions/workflows/check.yml)

Place calls from your Elixir processes and receive call events as messages.
Sipper handles SIP authentication, retransmissions and dialog cleanup.
Your application controls the audio and video.

Sipper is pure Elixir with no runtime package dependencies. It supports
outbound calls over UDP, TCP and TLS. Incoming calls are opt-in for one
loopback UDP peer.

## Install

Add Sipper to your Mix dependencies on Elixir 1.19 or later.

```elixir
{:sipper, "~> 0.5.0"}
```

Run `mix deps.get` to install it.

## Place a call from your app

If your voice session already owns the call, [dial directly](docs/managed-calls.md#place-a-call).
For a softphone with several lines, a GenServer per call can forward events
to the session and handle hangup requests.

```elixir
defmodule MyApp.Phone do
  use GenServer

  def dial(account, target, offer_sdp) do
    GenServer.start_link(__MODULE__, {self(), account, target, offer_sdp})
  end

  def hangup(phone), do: GenServer.call(phone, :hangup)

  def init({session, account, target, offer_sdp}) do
    monitor = Sipper.monitor(account)

    case Sipper.call(account, target, offer: offer_sdp) do
      {:ok, call} -> {:ok, %{call: call, session: session, monitor: monitor}}
      {:error, reason} -> {:stop, reason}
    end
  end

  def handle_call(:hangup, _from, state) do
    {:reply, Sipper.hangup(state.call), state}
  end

  def handle_info({:sipper_call, call, event}, %{call: call} = state) do
    send(state.session, {:phone, self(), event})

    case event do
      {:ended, _, _} -> {:stop, :normal, state}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, _, _}, %{monitor: ref} = state) do
    send(state.session, {:phone, self(), :account_down})
    {:stop, :normal, state}
  end
end
```

From your voice session, pass a [managed account PID](docs/managed-calls.md#configure-your-application)
and the SDP offer from your media stack.

```elixir
{:ok, phone} = MyApp.Phone.dial(account, "sip:600@pbx.example.com", offer_sdp)

# When the user clicks Hang up
MyApp.Phone.hangup(phone)
```

Keep each SDP answer by leg. Start audio when the session receives
`{:phone, ^phone, {:connected, leg}}` for the selected leg.

See [account loss and admission timeouts](docs/managed-calls.md#handle-timeouts-and-termination)
or [supervise a call that outlives a web request](docs/managed-calls.md#supervise-a-call).

## Guides

- [Managed outbound calls](docs/managed-calls.md)
- [Incoming calls](docs/incoming-calls.md)
- [Registration](docs/registration.md)
- [Asterisk quick start](docs/asterisk.md)
- [Protocol support](docs/protocol-support.md)
- [Low-level SIP transactions](docs/low-level.md)
- [API reference](https://hexdocs.pm/sipper/)
- [Development and releases](docs/development.md)
- [Changelog](CHANGELOG.md)

Licensed under [Apache 2.0](https://github.com/HashNuke/sipper/blob/main/LICENSE).
See [NOTICE](https://github.com/HashNuke/sipper/blob/main/NOTICE) for attribution.
