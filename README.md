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

Give each call a temporary GenServer. It owns the call after the web request
returns, forwards events to your media process and handles hangup requests.
A crash won’t automatically redial.

```elixir
defmodule MyApp.Call do
  use GenServer, restart: :temporary

  def start_link(args), do: GenServer.start_link(__MODULE__, args)
  def hangup(pid), do: GenServer.call(pid, :hangup)

  def init({account, destination, offer_sdp, media}) do
    monitor = Sipper.monitor(account)

    case Sipper.call(account, destination, offer: offer_sdp) do
      {:ok, call} -> {:ok, %{call: call, media: media, monitor: monitor}}
      {:error, reason} -> {:stop, reason}
    end
  end

  def handle_call(:hangup, _from, state) do
    {:reply, Sipper.hangup(state.call), state}
  end

  def handle_info({:sipper_call, call, event}, %{call: call} = state) do
    send(state.media, {:call, self(), event})

    case event do
      {:ended, _, _} -> {:stop, :normal, state}
      _ -> {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, _, _}, %{monitor: ref} = state) do
    send(state.media, {:call, self(), :account_down})
    {:stop, :normal, state}
  end
end
```

With a [managed account PID](docs/managed-calls.md) and a `DynamicSupervisor`
named `MyApp.Calls`, start a call using the SDP offer from your media process.

```elixir
args = {account, "sip:600@pbx.example.com", offer_sdp, media_pid}
{:ok, pid} = DynamicSupervisor.start_child(MyApp.Calls, {MyApp.Call, args})

# When the user clicks Hang up
MyApp.Call.hangup(pid)
```

The media process receives `{:call, pid, event}`. Keep each SDP answer by
leg and start audio when `{:connected, leg}` selects the winning leg.
See [call events and cleanup](docs/managed-calls.md#place-a-call).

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
