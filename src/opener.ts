import { mount } from 'svelte';
import App from './lib/App.svelte';
import './theme.css';

mount(App, { target: document.getElementById('opener')! });
